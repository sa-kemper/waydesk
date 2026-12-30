//! Kerberos login on the RDP port (docs/KERBEROS-DESIGN.md): the settings, the service keys, and the rule that turns the
//! principal of a ticket into a local account. The protocol side lives in the patched ironrdp-server; the decision per
//! connection in kerberoslogin.rs.
//!
//! Ports and adapters: `ServiceKeys` (what keys the acceptor decrypts tickets with) has the adapter `Keytab`; `AccountMapper`
//! (which account a principal is) has the adapter `RealmAllowlist`. Everything here is plain functions on text and bytes,
//! except `Keytab::load`, so every rule can be tried in a test.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, ensure, Context as _};
use ironrdp_server::sspi::kerberos::ServerProperties;
use ironrdp_server::sspi::{KerberosConfig, KerberosServerConfig, Secret};
use tracing::warn;

use crate::keytab;

/// The clock difference allowed between the client and this machine: Kerberos' usual five minutes.
pub const MAX_TIME_SKEW: Duration = Duration::from_secs(300);

/// How the local account is named after the principal `ana@EXAMPLE.COM`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameForm {
    /// `ana`.
    Short,
    /// `ana@example.com`, for sssd with `use_fully_qualified_names = True`.
    Qualified,
}

impl NameForm {
    /// The word of the setting (`short`, `qualified`), for the start-up line.
    pub fn word(self) -> &'static str {
        match self {
            NameForm::Short => "short",
            NameForm::Qualified => "qualified",
        }
    }
}

/// The settings of WAYDESK_KERBEROS_* (or the flags), validated. `None` from `from_values` means Kerberos is off.
#[derive(Clone, Debug)]
pub struct Settings {
    pub keytab: PathBuf,
    /// Realms whose principals may log in, as given (compared ASCII case-insensitively).
    pub realms: Vec<String>,
    /// Only these service names (`TERMSRV/host`) are taken from the keytab; `None` takes every `TERMSRV` entry.
    pub spns: Option<Vec<String>>,
    pub names: NameForm,
}

/// The items of a list setting, separated by spaces or commas.
fn list(value: &str) -> Vec<String> {
    value.split(|c: char| c == ',' || c.is_whitespace()).filter(|s| !s.is_empty()).map(str::to_owned).collect()
}

/// Whether `spn` is `TERMSRV/host`: the service in any case, a host with nothing that cannot be in a name component.
fn valid_spn(spn: &str) -> bool {
    match spn.split_once('/') {
        Some((service, host)) => service.eq_ignore_ascii_case("TERMSRV") && !host.is_empty() && !host.contains(|c: char| c == '/' || c == '@' || c == '\\' || c.is_whitespace()),
        None => false,
    }
}

impl Settings {
    /// From the four values (empty = not given). `Ok(None)` when the keytab is not given and nothing else is either; an error
    /// names the setting when the keytab is given without a realm, when a realm, a service name or a name form is given
    /// without the keytab (a setting that does nothing is a mistake, not a default), when the name form is not `short` or
    /// `qualified`, or when a service name is not `TERMSRV/host`. Lists are separated by spaces or commas.
    pub fn from_values(keytab: &str, realms: &str, spns: &str, names: &str) -> anyhow::Result<Option<Self>> {
        let keytab = keytab.trim();
        let realms = list(realms);
        let spns = list(spns);
        let names = names.trim();
        if keytab.is_empty() {
            ensure!(realms.is_empty(), "--kerberos-realms / WAYDESK_KERBEROS_REALMS needs --kerberos-keytab / WAYDESK_KERBEROS_KEYTAB (a realm without a keytab does nothing)");
            ensure!(spns.is_empty(), "--kerberos-spn / WAYDESK_KERBEROS_SPN needs --kerberos-keytab / WAYDESK_KERBEROS_KEYTAB (a service name without a keytab does nothing)");
            ensure!(names.is_empty(), "--kerberos-names / WAYDESK_KERBEROS_NAMES needs --kerberos-keytab / WAYDESK_KERBEROS_KEYTAB (a name form without a keytab does nothing)");
            return Ok(None);
        }
        ensure!(!realms.is_empty(), "--kerberos-keytab / WAYDESK_KERBEROS_KEYTAB needs --kerberos-realms / WAYDESK_KERBEROS_REALMS (with no realm nobody could log in)");
        for realm in &realms {
            ensure!(!realm.contains(|c: char| c == '@' || c == '/' || c == '\\'), "--kerberos-realms / WAYDESK_KERBEROS_REALMS: {realm:?} is not a realm name (EXAMPLE.COM)");
        }
        for spn in &spns {
            ensure!(valid_spn(spn), "--kerberos-spn / WAYDESK_KERBEROS_SPN: {spn:?} is not TERMSRV/host");
        }
        let names = match names {
            "" | "short" => NameForm::Short,
            "qualified" => NameForm::Qualified,
            other => bail!("--kerberos-names / WAYDESK_KERBEROS_NAMES: {other:?} is not short or qualified"),
        };
        let spns = if spns.is_empty() { None } else { Some(spns) };
        Ok(Some(Settings { keytab: PathBuf::from(keytab), realms, spns, names }))
    }
}

/// The keys the acceptor decrypts tickets with (a port).
pub trait ServiceKeys {
    /// Every service name (components, no realm) with its key: newest version, AES256 where the keytab has it.
    fn keys(&self) -> Vec<ServiceKey>;
}

/// One service name and its key.
#[derive(Clone)]
pub struct ServiceKey {
    pub components: Vec<String>,
    pub enctype: u16,
    pub key: Secret<Vec<u8>>,
}

/// Prints the name, the type and the key's length, never the key.
impl fmt::Debug for ServiceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceKey").field("name", &self.components.join("/")).field("enctype", &self.enctype).field("key_len", &self.key.as_ref().len()).finish()
    }
}

/// The keytab adapter: the `TERMSRV` keys of one file.
pub struct Keytab {
    keys: Vec<ServiceKey>,
    /// `TERMSRV/host@REALM kvno N aes256-cts-hmac-sha1-96`, one per key, for the start-up line.
    described: Vec<String>,
}

/// Prints the names the keys belong to (as the start-up line does), never a key: a keytab in a log or a test failure must not give the keys away.
impl fmt::Debug for Keytab {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keytab").field("keys", &self.described).finish()
    }
}

impl Keytab {
    /// Reads `path` and keeps its `TERMSRV` keys (`spns`: only these names). Fails with the path in the message when the file
    /// cannot be read, is not a keytab, or has no usable key; the message lists what was skipped (`rc4-hmac` entries, names
    /// not asked for) so the administrator sees why. Warns (does not refuse) when the file can be read by others than its
    /// owner and group (`mode & 0o004 != 0`): the keys let anyone impersonate this machine to domain clients.
    pub fn load(path: &Path, spns: Option<&[String]>) -> anyhow::Result<Self> {
        use std::os::unix::fs::PermissionsExt as _;
        let what = path.display().to_string();
        let meta = std::fs::metadata(path).with_context(|| format!("reading the keytab {what}"))?;
        if meta.permissions().mode() & 0o004 != 0 {
            warn!(path = %what, "the keytab can be read by everyone on this machine: install it root:waydesk 0640");
        }
        let bytes = std::fs::read(path).with_context(|| format!("reading the keytab {what}"))?;
        Self::from_bytes(&bytes, spns, &what)
    }

    /// The same from bytes (tests); `what` names the source in messages.
    pub fn from_bytes(bytes: &[u8], spns: Option<&[String]>, what: &str) -> anyhow::Result<Self> {
        let parsed = keytab::parse(bytes).map_err(|e| anyhow::anyhow!("{what}: {e}"))?;
        for s in &parsed.skipped {
            warn!(principal = %s.principal, enctype = %keytab::enctype_name(s.enctype), kvno = s.kvno, "keytab entry skipped: not an AES key");
        }
        // Everything left out, by name, for the message when nothing remains.
        let mut left_out: Vec<String> = parsed.skipped.iter().map(|s| format!("{} ({})", s.principal, keytab::enctype_name(s.enctype))).collect();
        left_out.extend(parsed.entries.iter().filter(|e| !e.is_service("TERMSRV")).map(|e| format!("{} (not TERMSRV)", e.principal())));
        let mut keys = Vec::new();
        let mut described = Vec::new();
        for entry in parsed.service_keys("TERMSRV") {
            let name = entry.components.join("/");
            let principal = entry.principal();
            if let Some(wanted) = spns {
                if !wanted.iter().any(|w| w.eq_ignore_ascii_case(&name)) {
                    left_out.push(format!("{principal} (not in --kerberos-spn)"));
                    continue;
                }
            }
            if entry.enctype == keytab::AES128_CTS_HMAC_SHA1_96 {
                warn!(principal = %principal, "the keytab has only an aes128 key for this name; sspi completes a login with AES256 only, so enable AES256 on the service account");
            }
            described.push(format!("{principal} kvno {} {}", entry.kvno, keytab::enctype_name(entry.enctype)));
            let keytab::Entry { components, enctype, key, .. } = entry;
            keys.push(ServiceKey { components, enctype, key: Secret::new(key) });
        }
        let found = if left_out.is_empty() { "nothing".to_owned() } else { left_out.join(", ") };
        ensure!(!keys.is_empty(), "{what}: no usable TERMSRV key (aes256-cts-hmac-sha1-96 or aes128-cts-hmac-sha1-96); found: {found}");
        Ok(Keytab { keys, described })
    }

    /// One line per key, without the key.
    pub fn describe(&self) -> &[String] {
        &self.described
    }
}

impl ServiceKeys for Keytab {
    fn keys(&self) -> Vec<ServiceKey> {
        self.keys.clone()
    }
}

/// Which account a principal is (a port).
pub trait AccountMapper: Send + Sync {
    /// The local account for `principal` (`user@realm` as sspi gives it), or the reason it is refused:
    /// `realm_not_allowed`, `bad_principal`. The answer is a candidate name; the login path checks the account.
    fn account_for(&self, principal: &str) -> Result<String, &'static str>;
}

/// The adapter of docs/KERBEROS-DESIGN.md section 6: a realm allowlist, the realm stripped or kept lower-case.
pub struct RealmAllowlist {
    /// Lower-cased.
    realms: Vec<String>,
    names: NameForm,
}

impl RealmAllowlist {
    pub fn new(realms: &[String], names: NameForm) -> Self {
        RealmAllowlist { realms: realms.iter().map(|r| r.to_ascii_lowercase()).collect(), names }
    }
}

impl AccountMapper for RealmAllowlist {
    fn account_for(&self, principal: &str) -> Result<String, &'static str> {
        let (account, realm) = split_principal(principal).ok_or("bad_principal")?;
        let realm = realm.to_ascii_lowercase();
        if !self.realms.iter().any(|r| *r == realm) {
            return Err("realm_not_allowed");
        }
        // Domain names are case-insensitive and sssd lower-cases them: `Ana` and `ana` are one person.
        let account = account.to_ascii_lowercase();
        if !plausible_account(&account) {
            return Err("bad_principal");
        }
        Ok(match self.names {
            NameForm::Short => account,
            NameForm::Qualified => format!("{account}@{realm}"),
        })
    }
}

/// Whether the name the client delegated is the principal's account (section 6, rule 5): the account parts agree ASCII
/// case-insensitively. The client may send the name in any of its shapes: `ana` with the domain apart, `ana@example.com`,
/// or `EXAMPLE\ana`; a UPN suffix or a NetBIOS domain is not compared to the realm. Active Directory lets a user's UPN
/// suffix differ from the realm (`ana@company.com` in the realm `AD.COMPANY.LOCAL`, and `mstsc` delegates the name as the
/// person logged on), and a NetBIOS domain cannot be mapped to a realm without a domain lookup. The password check is
/// what protects the account; this rule only keeps a password for another name from being counted against the mapped one.
pub fn delegated_matches(principal: &str, delegated_user: &str) -> bool {
    let Some((account, _realm)) = split_principal(principal) else { return false };
    let user = if let Some((_, user)) = delegated_user.split_once('\\') {
        user
    } else if let Some((user, _suffix)) = delegated_user.split_once('@') {
        user
    } else {
        delegated_user
    };
    !user.is_empty() && user.eq_ignore_ascii_case(account)
}

/// Splits `user@realm`; `None` for anything else (no `@`, two of them, a `\`, a `/`, an empty part).
fn split_principal(principal: &str) -> Option<(&str, &str)> {
    if principal.contains(|c: char| c == '\\' || c == '/') {
        return None;
    }
    let (account, realm) = principal.split_once('@')?;
    if account.is_empty() || realm.is_empty() || realm.contains('@') {
        return None;
    }
    Some((account, realm))
}

/// Whether `name` can be an account name here: 1 to 64 ASCII letters, digits, `_`, `.` or `-`, not starting with `-`.
fn plausible_account(name: &str) -> bool {
    (1..=64).contains(&name.len()) && !name.starts_with('-') && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
}

/// sspi's server configuration for these keys: the first key is the primary service name, the others are added; each host
/// component is also registered lower-cased and upper-cased when that differs (adcli writes the short name in upper case,
/// `TERMSRV/DESK`; people type it in lower case), because the name in the ticket is compared byte for byte.
pub fn server_config(keys: &dyn ServiceKeys, max_time_skew: Duration) -> anyhow::Result<KerberosServerConfig> {
    let keys = keys.keys();
    let mut names: Vec<(Vec<String>, Secret<Vec<u8>>)> = Vec::new();
    for k in &keys {
        // As written, then the host component lower-cased and upper-cased; a spelling that is already there is not added twice.
        let variants = [
            k.components.clone(),
            k.components.iter().enumerate().map(|(i, c)| if i == 0 { c.clone() } else { c.to_ascii_lowercase() }).collect::<Vec<String>>(),
            k.components.iter().enumerate().map(|(i, c)| if i == 0 { c.clone() } else { c.to_ascii_uppercase() }).collect::<Vec<String>>(),
        ];
        for components in variants {
            if !names.iter().any(|(n, _)| *n == components) {
                names.push((components, k.key.clone()));
            }
        }
    }
    let (first, rest) = names.split_first().context("no service key to register")?;
    let parts: Vec<&str> = first.0.iter().map(String::as_str).collect();
    let mut properties = ServerProperties::new(&parts, None, max_time_skew, Some(first.1.clone())).map_err(|e| anyhow::anyhow!("registering {}: {e}", first.0.join("/")))?;
    for (components, key) in rest {
        let parts: Vec<&str> = components.iter().map(String::as_str).collect();
        properties.add_service_key(&parts, key.clone()).map_err(|e| anyhow::anyhow!("registering {}: {e}", components.join("/")))?;
    }
    Ok(KerberosServerConfig {
        kerberos_config: KerberosConfig { kdc_url: None, client_computer_name: "waydesk".to_owned() },
        server_properties: properties,
    })
}

/// Everything the daemon keeps for Kerberos logins, built once at start.
pub struct Setup {
    pub config: Arc<KerberosServerConfig>,
    pub mapper: Arc<dyn AccountMapper>,
    /// For the start-up line: the keys by name and type, the realms, the name form.
    pub summary: String,
}

/// Reads the keytab and builds the acceptor configuration and the mapper; fails fast with a message that names the setting.
pub fn setup(settings: &Settings) -> anyhow::Result<Setup> {
    let keytab = Keytab::load(&settings.keytab, settings.spns.as_deref()).context("--kerberos-keytab / WAYDESK_KERBEROS_KEYTAB")?;
    let config = server_config(&keytab, MAX_TIME_SKEW).context("--kerberos-keytab / WAYDESK_KERBEROS_KEYTAB: registering the service names")?;
    let summary = format!("keys: {}; realms: {}; names: {}", keytab.describe().join(", "), settings.realms.join(" "), settings.names.word());
    Ok(Setup { config: Arc::new(config), mapper: Arc::new(RealmAllowlist::new(&settings.realms, settings.names)), summary })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keytab::{test_file, test_record, AES128_CTS_HMAC_SHA1_96, AES256_CTS_HMAC_SHA1_96};

    fn realms(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn a_principal_of_a_listed_realm_becomes_its_lower_case_account() {
        for given in ["example.com", "EXAMPLE.COM", "Example.Com"] {
            let mapper = RealmAllowlist::new(&realms(&[given]), NameForm::Short);
            assert_eq!(mapper.account_for("Ana@EXAMPLE.COM"), Ok("ana".to_owned()), "{given}");
            assert_eq!(mapper.account_for("ana@example.com"), Ok("ana".to_owned()), "{given}");
        }
    }

    #[test]
    fn a_realm_that_is_not_listed_is_refused_and_so_is_a_trusted_one() {
        let mapper = RealmAllowlist::new(&realms(&["EXAMPLE.COM"]), NameForm::Short);
        assert_eq!(mapper.account_for("ana@other.com"), Err("realm_not_allowed"));
        assert_eq!(mapper.account_for("ana@sub.example.com"), Err("realm_not_allowed"), "a child or trusted realm has to be listed itself");
        assert_eq!(mapper.account_for("ana@example.com.evil.net"), Err("realm_not_allowed"));
        let two = RealmAllowlist::new(&realms(&["EXAMPLE.COM", "SUB.EXAMPLE.COM"]), NameForm::Short);
        assert_eq!(two.account_for("ana@sub.example.com"), Ok("ana".to_owned()));
        let none = RealmAllowlist::new(&realms(&[]), NameForm::Short);
        assert_eq!(none.account_for("ana@example.com"), Err("realm_not_allowed"), "no realm, nobody");
    }

    #[test]
    fn an_enterprise_name_is_judged_by_its_suffix_because_sspi_drops_the_realm() {
        // sspi delivers an NT-ENTERPRISE client name as written (`ana@company.com`) and keeps the ticket's realm to itself, so the
        // allowlist can only be applied to the suffix: a suffix that is not listed is refused, a listed one is taken for the realm.
        let mapper = RealmAllowlist::new(&realms(&["EXAMPLE.COM"]), NameForm::Short);
        assert_eq!(mapper.account_for("ana@company.com"), Err("realm_not_allowed"), "an alternative UPN suffix has to be listed to be accepted");
        let both = RealmAllowlist::new(&realms(&["EXAMPLE.COM", "company.com"]), NameForm::Short);
        assert_eq!(both.account_for("ana@company.com"), Ok("ana".to_owned()));
        assert_eq!(both.account_for("a@b@company.com"), Err("bad_principal"), "an enterprise name with two @ is not an account");
    }

    #[test]
    fn qualified_names_keep_the_realm_in_lower_case() {
        let mapper = RealmAllowlist::new(&realms(&["EXAMPLE.COM"]), NameForm::Qualified);
        assert_eq!(mapper.account_for("Ana@EXAMPLE.COM"), Ok("ana@example.com".to_owned()));
        assert_eq!(mapper.account_for("ana@example.com"), Ok("ana@example.com".to_owned()));
    }

    #[test]
    fn bad_principals_are_refused() {
        let mapper = RealmAllowlist::new(&realms(&["EXAMPLE.COM"]), NameForm::Short);
        let long = format!("{}@example.com", "a".repeat(65));
        let bad = ["", "ana", "@example.com", "ana@", "@", "a@b@c", "EXAMPLE\\ana@example.com", "EX\\ana", "host/x@example.com", "ana ana@example.com", "-x@example.com", "desk$@example.com", "ana:x@example.com", "ana\n@example.com", "änä@example.com", "ana@other.com/x", long.as_str()];
        for bad in bad {
            assert_eq!(mapper.account_for(bad), Err("bad_principal"), "{bad:?}");
        }
        let longest = "a".repeat(64);
        assert_eq!(mapper.account_for(&format!("{longest}@example.com")), Ok(longest), "64 is the longest");
        assert_eq!(mapper.account_for("a.b_c-d9@example.com"), Ok("a.b_c-d9".to_owned()));
    }

    #[test]
    fn the_delegated_name_must_be_the_principals_account() {
        assert!(delegated_matches("ana@example.com", "ana"));
        assert!(delegated_matches("ana@example.com", "Ana"));
        assert!(delegated_matches("ana@example.com", "EXAMPLE\\ana"), "a down-level name as the client sent it");
        assert!(delegated_matches("ana@example.com", "ana@example.com"), "a UPN as the client sent it");
        assert!(delegated_matches("ana@example.com", "ana@Example.COM"));
        assert!(delegated_matches("ana@example.com", "ana@other.com"), "an alternative UPN suffix is not compared to the realm");
        assert!(delegated_matches("ana@example.com", "OTHER\\ana"), "a NetBIOS domain is not compared to the realm");
        assert!(!delegated_matches("ana@example.com", "bob"));
        assert!(!delegated_matches("ana@example.com", "bob@example.com"));
        assert!(!delegated_matches("ana@example.com", "EXAMPLE\\bob"));
        assert!(!delegated_matches("ana@example.com", ""));
        assert!(!delegated_matches("ana@example.com", "@example.com"));
        assert!(!delegated_matches("ana@example.com", "EXAMPLE\\"));
        assert!(!delegated_matches("not a principal", "ana"));
    }

    #[test]
    fn settings_are_off_when_nothing_is_set() {
        assert!(Settings::from_values("", "", "", "").unwrap().is_none());
        assert!(Settings::from_values("  ", " ", "", "").unwrap().is_none());
    }

    #[test]
    fn settings_refuse_a_keytab_without_a_realm_and_a_realm_without_a_keytab() {
        let err = Settings::from_values("/etc/waydesk/krb5.keytab", "", "", "").unwrap_err().to_string();
        assert!(err.contains("--kerberos-realms"), "{err}");
        let err = Settings::from_values("", "EXAMPLE.COM", "", "").unwrap_err().to_string();
        assert!(err.contains("--kerberos-keytab") && err.contains("--kerberos-realms"), "{err}");
        let err = Settings::from_values("", "", "TERMSRV/desk", "").unwrap_err().to_string();
        assert!(err.contains("--kerberos-keytab") && err.contains("--kerberos-spn"), "{err}");
        let err = Settings::from_values("", "", "", "short").unwrap_err().to_string();
        assert!(err.contains("--kerberos-keytab") && err.contains("--kerberos-names"), "{err}");

        let settings = Settings::from_values("/etc/waydesk/krb5.keytab", "EXAMPLE.COM, sub.example.com", "", "").unwrap().unwrap();
        assert_eq!(settings.keytab, PathBuf::from("/etc/waydesk/krb5.keytab"));
        assert_eq!(settings.realms, vec!["EXAMPLE.COM".to_owned(), "sub.example.com".to_owned()]);
        assert_eq!(settings.spns, None);
        assert_eq!(settings.names, NameForm::Short);
    }

    #[test]
    fn settings_refuse_an_unknown_name_form_and_a_bad_spn() {
        let err = Settings::from_values("/k", "EXAMPLE.COM", "", "long").unwrap_err().to_string();
        assert!(err.contains("--kerberos-names") && err.contains("long"), "{err}");
        for bad in ["TERMSRV", "TERMSRV/", "host/desk", "TERMSRV/desk@EXAMPLE.COM", "TERMSRV/a/b", "/desk"] {
            let err = Settings::from_values("/k", "EXAMPLE.COM", bad, "").unwrap_err().to_string();
            assert!(err.contains("--kerberos-spn") && err.contains(bad), "{bad:?}: {err}");
        }
        assert!(Settings::from_values("/k", "EXAMPLE.COM", "TERMSRV/EX\\desk", "").is_err(), "a backslash is not part of a host name");
        for bad in ["EXAMPLE.COM/x", "ana@EXAMPLE.COM", "EX\\AMPLE"] {
            let err = Settings::from_values("/k", bad, "", "").unwrap_err().to_string();
            assert!(err.contains("--kerberos-realms"), "{bad:?}: {err}");
        }
        let settings = Settings::from_values("/k", "EXAMPLE.COM", "TERMSRV/desk.example.com termsrv/DESK", "qualified").unwrap().unwrap();
        assert_eq!(settings.spns, Some(vec!["TERMSRV/desk.example.com".to_owned(), "termsrv/DESK".to_owned()]));
        assert_eq!(settings.names, NameForm::Qualified);
        assert_eq!(settings.names.word(), "qualified");
    }

    /// An AES256 key for the long name, an AES128 key for the short one, and an RC4 entry the parser leaves out.
    fn two_key_file() -> Vec<u8> {
        test_file(&[
            test_record("EXAMPLE.COM", &["TERMSRV", "desk.example.com"], 3, AES256_CTS_HMAC_SHA1_96, &[0xA5; 32]),
            test_record("EXAMPLE.COM", &["TERMSRV", "DESK"], 3, AES128_CTS_HMAC_SHA1_96, &[0x5A; 16]),
            test_record("EXAMPLE.COM", &["TERMSRV", "desk.example.com"], 3, 23, &[0x22; 16]),
        ])
    }

    #[test]
    fn a_keytab_in_memory_yields_registered_service_names() {
        let keytab = Keytab::from_bytes(&two_key_file(), None, "test keytab").unwrap();
        let described: Vec<&str> = keytab.describe().iter().map(String::as_str).collect();
        assert_eq!(described, vec!["TERMSRV/desk.example.com@EXAMPLE.COM kvno 3 aes256-cts-hmac-sha1-96", "TERMSRV/DESK@EXAMPLE.COM kvno 3 aes128-cts-hmac-sha1-96"]);
        let keys = keytab.keys();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].components, vec!["TERMSRV".to_owned(), "desk.example.com".to_owned()]);
        assert_eq!(keys[0].enctype, AES256_CTS_HMAC_SHA1_96);
        let shown = format!("{:?}", keys[0]);
        assert!(shown.contains("TERMSRV/desk.example.com") && shown.contains("key_len: 32"), "{shown}");
        assert!(!shown.contains("165") && !shown.contains("A5") && !shown.contains("a5"), "the key is not printed: {shown}");

        let config = server_config(&keytab, MAX_TIME_SKEW).unwrap();
        assert!(config.kerberos_config.kdc_url.is_none(), "no KDC is asked; the ticket is checked with the key alone");
        assert_eq!(config.server_properties.max_time_skew, MAX_TIME_SKEW);
        assert!(config.server_properties.ticket_decryption_key.is_some());
        // desk.example.com as written and upper-cased, DESK as written and lower-cased: four names, the first of them the primary one.
        assert_eq!(config.server_properties.additional_service_keys.len(), 3);

        let wanted = vec!["TERMSRV/other".to_owned()];
        let err = format!("{:#}", Keytab::from_bytes(&two_key_file(), Some(wanted.as_slice()), "test keytab").unwrap_err());
        assert!(err.contains("test keytab") && err.contains("no usable TERMSRV key"), "{err}");
        assert!(err.contains("TERMSRV/desk.example.com@EXAMPLE.COM (not in --kerberos-spn)") && err.contains("TERMSRV/DESK@EXAMPLE.COM (not in --kerberos-spn)") && err.contains("rc4-hmac"), "{err}");

        let wanted = vec!["termsrv/desk".to_owned()];
        let one = Keytab::from_bytes(&two_key_file(), Some(wanted.as_slice()), "test keytab").unwrap();
        assert_eq!(one.keys().len(), 1, "the service name is compared without regard to case");
        assert_eq!(one.keys()[0].components[1], "DESK");
        assert_eq!(one.keys()[0].enctype, AES128_CTS_HMAC_SHA1_96);
    }

    #[test]
    fn rc4_only_keytabs_are_refused_with_the_reason() {
        let file = test_file(&[
            test_record("EXAMPLE.COM", &["TERMSRV", "desk.example.com"], 3, 23, &[0x22; 16]),
            test_record("EXAMPLE.COM", &["host", "desk.example.com"], 3, AES256_CTS_HMAC_SHA1_96, &[0x11; 32]),
        ]);
        let err = format!("{:#}", Keytab::from_bytes(&file, None, "test keytab").unwrap_err());
        assert!(err.contains("no usable TERMSRV key") && err.contains("TERMSRV/desk.example.com@EXAMPLE.COM (rc4-hmac)") && err.contains("host/desk.example.com@EXAMPLE.COM (not TERMSRV)"), "{err}");
        let err = format!("{:#}", Keytab::from_bytes(b"\x05\x01", None, "test keytab").unwrap_err());
        assert!(err.starts_with("test keytab: version 1"), "{err}");
        let err = format!("{:#}", Keytab::from_bytes(&test_file(&[]), None, "test keytab").unwrap_err());
        assert!(err.contains("found: nothing"), "{err}");
    }

    #[test]
    fn an_empty_key_list_cannot_make_a_configuration() {
        struct NoKeys;
        impl ServiceKeys for NoKeys {
            fn keys(&self) -> Vec<ServiceKey> {
                Vec::new()
            }
        }
        assert!(server_config(&NoKeys, MAX_TIME_SKEW).is_err());
    }

    #[test]
    fn one_spelling_of_a_name_is_registered_once() {
        struct Same;
        impl ServiceKeys for Same {
            fn keys(&self) -> Vec<ServiceKey> {
                vec![
                    ServiceKey { components: vec!["TERMSRV".to_owned(), "desk".to_owned()], enctype: AES256_CTS_HMAC_SHA1_96, key: Secret::new(vec![1; 32]) },
                    ServiceKey { components: vec!["TERMSRV".to_owned(), "DESK".to_owned()], enctype: AES256_CTS_HMAC_SHA1_96, key: Secret::new(vec![2; 32]) },
                ]
            }
        }
        let config = server_config(&Same, MAX_TIME_SKEW).unwrap();
        assert_eq!(config.server_properties.additional_service_keys.len(), 1, "desk and DESK, each once, whichever key came first");
    }
}

/// The AP-REQ that FreeRDP 3.15 (MIT Kerberos, a Samba domain) sent the lab on 2026-12-30, inside its SPNEGO NegTokenTarg, as the
/// daemon logged it. sspi's acceptor refused it with "expected TgtReq or ApReq" and swallowed the reason; these tests decode the same
/// bytes piece by piece with the crates sspi uses, so a failure names the piece. The ticket is encrypted with a throwaway lab key.
#[cfg(test)]
mod freerdp_ap_req {
    use picky_krb::data_types::{ApOptions, EncryptedData, Ticket};
    use picky_krb::gss_api::{KrbMessage, NegTokenTarg1};
    use picky_krb::messages::ApReq;

    const TOKEN: &[u8] = include_bytes!("testdata/freerdp-3.15-apreq-spnego.bin");
    // Offsets into TOKEN (a DER walk): the GSS-API InitialContextToken, the AP-REQ inside it, and the AP-REQ's fields.
    const GSS: usize = 16;
    const AP_REQ: usize = 33;
    const OPTIONS: (usize, usize) = (53, 60);
    const TICKET: (usize, usize) = (64, 1247);
    const AUTHENTICATOR: (usize, usize) = (1250, 1455);

    /// The SPNEGO envelope around it: a NegTokenTarg without negState and supportedMech, only the responseToken. sspi takes the
    /// responseToken out of this and hands it to the Kerberos acceptor; an envelope read as empty leaves that acceptor with nothing.
    #[test]
    fn the_spnego_envelope_of_freerdp_yields_its_response_token() {
        let targ = picky_asn1_der::from_bytes::<NegTokenTarg1>(TOKEN).unwrap_or_else(|e| panic!("NegTokenTarg of FreeRDP: {e:?}"));
        let inner = targ.0;
        let token = inner.response_token.0.map(|t| t.0.0);
        assert_eq!(token.as_ref().map(|t| t.len()), Some(AP_REQ + (TOKEN.len() - AP_REQ) - GSS), "the responseToken is the GSS token");
        assert_eq!(token.as_deref().map(|t| &t[..2]), Some(&TOKEN[GSS..GSS + 2]), "and it starts with the GSS-API tag");
        assert!(inner.neg_result.0.is_none(), "negState is absent in this envelope");
        assert!(inner.mech_list_mic.0.is_none(), "and so is the mechListMIC");
    }

    #[test]
    fn the_ap_req_of_freerdp_decodes_with_picky_krb() {
        let mut failed = Vec::new();
        if let Err(e) = picky_asn1_der::from_bytes::<ApOptions>(&TOKEN[OPTIONS.0..OPTIONS.1]) {
            failed.push(format!("ap-options: {e:?}"));
        }
        if let Err(e) = picky_asn1_der::from_bytes::<Ticket>(&TOKEN[TICKET.0..TICKET.1]) {
            failed.push(format!("ticket: {e:?}"));
        }
        if let Err(e) = picky_asn1_der::from_bytes::<EncryptedData>(&TOKEN[AUTHENTICATOR.0..AUTHENTICATOR.1]) {
            failed.push(format!("authenticator: {e:?}"));
        }
        if let Err(e) = picky_asn1_der::from_bytes::<ApReq>(&TOKEN[AP_REQ..]) {
            failed.push(format!("ap-req: {e:?}"));
        }
        match KrbMessage::<ApReq>::decode_application_krb_message(&TOKEN[GSS..]) {
            Ok(m) => assert_eq!(m.0.krb5_token_id, [1, 0], "the token id of an AP-REQ"),
            Err(e) => failed.push(format!("gss token: {e:?}")),
        }
        assert!(failed.is_empty(), "sspi's decoders refuse FreeRDP's AP-REQ:\n{}", failed.join("\n"));
    }
}
