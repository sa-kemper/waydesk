//! The MIT keytab file: the keys the domain gave this machine, read without libkrb5 (sspi has no keytab reader). Pure: bytes in,
//! entries out; the caller reads the file (`kerberos::Keytab::load`) and never logs a key.
//!
//! Format (MIT Kerberos documentation, keytab_file_format): byte 5, a version byte (2: big-endian; 1: the writer's byte order,
//! refused here), then records of a signed 32 bit length: positive for an entry, negative for a hole, zero for the end.
//! An entry is a principal (component count, realm, components, name type), a timestamp, an 8 bit key version, the
//! encryption type, the key, and since MIT 1.14 a 32 bit key version that wins when present and not zero. An entry may be
//! shorter than its record; the reader always moves by the record length.

use std::fmt;

/// aes128-cts-hmac-sha1-96 (RFC 3962): a 16 byte key.
pub const AES128_CTS_HMAC_SHA1_96: u16 = 17;
/// aes256-cts-hmac-sha1-96 (RFC 3962): a 32 byte key. The only type sspi's server side encrypts with, so the one that has to be there.
pub const AES256_CTS_HMAC_SHA1_96: u16 = 18;

/// One key of the keytab.
#[derive(Clone, PartialEq, Eq)]
pub struct Entry {
    /// The service principal without the realm, as components (`["TERMSRV", "desk.example.com"]`).
    pub components: Vec<String>,
    pub realm: String,
    /// The key version: the 32 bit field when present and not zero, else the 8 bit one.
    pub kvno: u32,
    /// `AES128_CTS_HMAC_SHA1_96` or `AES256_CTS_HMAC_SHA1_96`; other types never make an `Entry`.
    pub enctype: u16,
    pub key: Vec<u8>,
}

/// Prints the name, the version and the type, never the key.
impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry").field("principal", &self.principal()).field("kvno", &self.kvno).field("enctype", &self.enctype).finish()
    }
}

impl Entry {
    /// `TERMSRV/desk.example.com@EXAMPLE.COM`.
    pub fn principal(&self) -> String {
        format!("{}@{}", self.components.join("/"), self.realm)
    }

    /// The service, `TERMSRV` of `TERMSRV/host`, compared ASCII case-insensitively.
    pub fn is_service(&self, service: &str) -> bool {
        self.components.first().is_some_and(|c| c.eq_ignore_ascii_case(service))
    }
}

/// An entry the server cannot use, kept by name so the administrator sees why a ticket fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Skipped {
    pub principal: String,
    pub enctype: u16,
    pub kvno: u32,
}

/// What a keytab holds for us.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Keytab {
    pub entries: Vec<Entry>,
    /// Entries of other encryption types (23 rc4-hmac, 16 des3-cbc-sha1-kd, ...), in file order.
    pub skipped: Vec<Skipped>,
}

/// A cursor over one record; every read says what it wanted when the record ends before it.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Reader { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn take(&mut self, n: usize, what: &str) -> Result<&'a [u8], String> {
        if self.remaining() < n {
            return Err(format!("the record ends before the {what} ({} bytes left, {n} needed)", self.remaining()));
        }
        let out = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    fn u8(&mut self, what: &str) -> Result<u8, String> {
        Ok(self.take(1, what)?[0])
    }

    fn u16(&mut self, what: &str) -> Result<u16, String> {
        let b = self.take(2, what)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self, what: &str) -> Result<u32, String> {
        let b = self.take(4, what)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// A counted string (`data` in MIT's grammar), as UTF-8.
    fn data(&mut self, what: &str) -> Result<String, String> {
        let len = usize::from(self.u16(what)?);
        let bytes = self.take(len, what)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| format!("the {what} is not UTF-8"))
    }
}

/// The record length that introduces each record: the only signed field of the format.
fn record_length(bytes: &[u8], pos: usize) -> Result<i32, String> {
    match bytes.get(pos..pos + 4) {
        Some(b) => Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]])),
        None => Err("the file ends inside a record length".to_owned()),
    }
}

/// One entry, parsed inside its record. `Ok(Err(skipped))` is an entry of an encryption type we do not use.
fn parse_entry(record: &[u8]) -> Result<Result<Entry, Skipped>, String> {
    let mut r = Reader::new(record);
    let count = usize::from(r.u16("component count")?);
    let realm = r.data("realm")?;
    let mut components = Vec::with_capacity(count.min(16));
    for _ in 0..count {
        components.push(r.data("name component")?);
    }
    let _name_type = r.u32("name type")?;
    let _timestamp = r.u32("timestamp")?;
    let vno8 = r.u8("key version")?;
    let enctype = r.u16("encryption type")?;
    let key_len = usize::from(r.u16("key length")?);
    let key = r.take(key_len, "key")?.to_vec();
    // The 32 bit key version came with MIT 1.14; older writers end the entry after the key.
    let vno32 = if r.remaining() >= 4 { r.u32("32 bit key version")? } else { 0 };
    let kvno = if vno32 != 0 { vno32 } else { u32::from(vno8) };
    let principal = format!("{}@{}", components.join("/"), realm);
    let expected = match enctype {
        AES128_CTS_HMAC_SHA1_96 => 16,
        AES256_CTS_HMAC_SHA1_96 => 32,
        _ => return Ok(Err(Skipped { principal, enctype, kvno })),
    };
    if key.len() != expected {
        return Err(format!("{principal}: a {expected} byte key is expected for {}, the entry has {}", enctype_name(enctype), key.len()));
    }
    Ok(Ok(Entry { components, realm, kvno, enctype, key }))
}

/// Parses a keytab in FILE format version 2. Version 1 is refused (its integers are in the writer's byte order, and every
/// tool of the last decade writes version 2). A record that does not hold a whole entry, a key whose length does not fit
/// its type, or a name that is not UTF-8 is an error naming the record number.
pub fn parse(bytes: &[u8]) -> Result<Keytab, String> {
    match (bytes.first(), bytes.get(1)) {
        (Some(5), Some(2)) => {}
        (Some(5), Some(1)) => return Err("version 1 keytabs are not supported, write it again with ktutil".to_owned()),
        _ => return Err("not a keytab".to_owned()),
    }
    let mut keytab = Keytab::default();
    let mut pos = 2;
    let mut number = 0usize;
    while pos < bytes.len() {
        let len = record_length(bytes, pos)?;
        pos += 4;
        number += 1;
        if len == 0 {
            break;
        }
        // `unsigned_abs` cannot overflow where `-len` on i32::MIN would.
        let size = usize::try_from(len.unsigned_abs()).map_err(|_| format!("record {number}: an impossible length"))?;
        let end = pos.checked_add(size).filter(|end| *end <= bytes.len()).ok_or_else(|| format!("record {number} is cut short ({} bytes of {size})", bytes.len() - pos))?;
        if len > 0 {
            match parse_entry(&bytes[pos..end]).map_err(|e| format!("record {number}: {e}"))? {
                Ok(entry) => keytab.entries.push(entry),
                Err(skipped) => keytab.skipped.push(skipped),
            }
        }
        pos = end;
    }
    Ok(keytab)
}

impl Keytab {
    /// The one key to use for every principal of `service`: per name (components) the newest key version, and within a version AES256
    /// before AES128 (sspi takes one key per name). AES128 only when AES256 is absent for that name; the caller warns then.
    pub fn service_keys(&self, service: &str) -> Vec<Entry> {
        let mut chosen: Vec<Entry> = Vec::new();
        for entry in self.entries.iter().filter(|e| e.is_service(service)) {
            match chosen.iter_mut().find(|c| c.components == entry.components) {
                None => chosen.push(entry.clone()),
                Some(current) => {
                    let newer = entry.kvno > current.kvno;
                    let stronger = entry.kvno == current.kvno && entry.enctype == AES256_CTS_HMAC_SHA1_96 && current.enctype != AES256_CTS_HMAC_SHA1_96;
                    if newer || stronger {
                        *current = entry.clone();
                    }
                }
            }
        }
        chosen
    }
}

/// The name of an encryption type for log lines (`aes256-cts-hmac-sha1-96`, `rc4-hmac`, `des3-cbc-sha1-kd`, `etype N`).
pub fn enctype_name(enctype: u16) -> String {
    match enctype {
        1 => "des-cbc-crc".to_owned(),
        3 => "des-cbc-md5".to_owned(),
        16 => "des3-cbc-sha1-kd".to_owned(),
        AES128_CTS_HMAC_SHA1_96 => "aes128-cts-hmac-sha1-96".to_owned(),
        AES256_CTS_HMAC_SHA1_96 => "aes256-cts-hmac-sha1-96".to_owned(),
        19 => "aes128-cts-hmac-sha256-128".to_owned(),
        20 => "aes256-cts-hmac-sha384-192".to_owned(),
        23 => "rc4-hmac".to_owned(),
        24 => "rc4-hmac-exp".to_owned(),
        25 => "camellia128-cts-cmac".to_owned(),
        26 => "camellia256-cts-cmac".to_owned(),
        other => format!("etype {other}"),
    }
}

/// One record with its length prefix, the 8 bit and the 32 bit key version given separately (`None`: a pre-1.14 writer that ends after the key).
#[cfg(test)]
pub(crate) fn test_record_versions(realm: &str, components: &[&str], vno8: u8, vno32: Option<u32>, enctype: u16, key: &[u8]) -> Vec<u8> {
    fn data(out: &mut Vec<u8>, s: &str) {
        out.extend_from_slice(&u16::try_from(s.len()).unwrap().to_be_bytes());
        out.extend_from_slice(s.as_bytes());
    }
    let mut entry = Vec::new();
    entry.extend_from_slice(&u16::try_from(components.len()).unwrap().to_be_bytes());
    data(&mut entry, realm);
    for c in components {
        data(&mut entry, c);
    }
    entry.extend_from_slice(&1u32.to_be_bytes()); // name type NT-PRINCIPAL
    entry.extend_from_slice(&0x6952_3A10u32.to_be_bytes()); // timestamp
    entry.push(vno8);
    entry.extend_from_slice(&enctype.to_be_bytes());
    entry.extend_from_slice(&u16::try_from(key.len()).unwrap().to_be_bytes());
    entry.extend_from_slice(key);
    if let Some(v) = vno32 {
        entry.extend_from_slice(&v.to_be_bytes());
    }
    let mut record = i32::try_from(entry.len()).unwrap().to_be_bytes().to_vec();
    record.extend_from_slice(&entry);
    record
}

/// One record with its length prefix, as MIT 1.14 and later write it (both key version fields agree), shared with the kerberos.rs tests.
#[cfg(test)]
pub(crate) fn test_record(realm: &str, components: &[&str], kvno: u32, enctype: u16, key: &[u8]) -> Vec<u8> {
    test_record_versions(realm, components, kvno.to_be_bytes()[3], Some(kvno), enctype, key)
}

/// A version 2 file (`05 02`) of these records.
#[cfg(test)]
pub(crate) fn test_file(records: &[Vec<u8>]) -> Vec<u8> {
    let mut file = vec![5, 2];
    for r in records {
        file.extend_from_slice(r);
    }
    file
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY256: [u8; 32] = [0xA5; 32];
    const KEY128: [u8; 16] = [0x5A; 16];

    #[test]
    fn a_version_2_keytab_yields_its_termsrv_keys() {
        // The research's example record, byte by byte, so that the test helper is checked against the specification and not against itself.
        let mut by_hand = vec![0x00, 0x00, 0x00, 0x5B, 0x00, 0x02];
        by_hand.extend_from_slice(&[0x00, 0x0B]);
        by_hand.extend_from_slice(b"EXAMPLE.COM");
        by_hand.extend_from_slice(&[0x00, 0x07]);
        by_hand.extend_from_slice(b"TERMSRV");
        by_hand.extend_from_slice(&[0x00, 0x10]);
        by_hand.extend_from_slice(b"desk.example.com");
        by_hand.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x69, 0x52, 0x3A, 0x10, 0x03, 0x00, 0x12, 0x00, 0x20]);
        by_hand.extend_from_slice(&KEY256);
        by_hand.extend_from_slice(&[0x00, 0x00, 0x00, 0x03]);
        assert_eq!(by_hand.len(), 4 + 91);
        assert_eq!(test_record("EXAMPLE.COM", &["TERMSRV", "desk.example.com"], 3, AES256_CTS_HMAC_SHA1_96, &KEY256), by_hand, "the helper writes what the specification says");

        let host = test_record("EXAMPLE.COM", &["host", "desk.example.com"], 3, AES256_CTS_HMAC_SHA1_96, &[0x11; 32]);
        let keytab = parse(&test_file(&[by_hand, host])).unwrap();
        assert_eq!(keytab.entries.len(), 2);
        assert!(keytab.skipped.is_empty());
        let keys = keytab.service_keys("TERMSRV");
        assert_eq!(keys.len(), 1, "the host/ entry is not a TERMSRV key");
        assert_eq!(keys[0].principal(), "TERMSRV/desk.example.com@EXAMPLE.COM");
        assert_eq!(keys[0].components, vec!["TERMSRV".to_owned(), "desk.example.com".to_owned()]);
        assert_eq!(keys[0].realm, "EXAMPLE.COM");
        assert_eq!(keys[0].kvno, 3);
        assert_eq!(keys[0].enctype, AES256_CTS_HMAC_SHA1_96);
        assert_eq!(keys[0].key, KEY256.to_vec());
        assert!(keys[0].is_service("termsrv"), "the service is compared without regard to case");
    }

    #[test]
    fn a_version_1_keytab_is_refused_with_a_clear_message() {
        let err = parse(&[5, 1, 0, 0, 0, 0]).unwrap_err();
        assert!(err.contains("version 1"), "{err}");
        assert_eq!(parse(&[4, 2]).unwrap_err(), "not a keytab");
        assert_eq!(parse(b"PK\x03\x04").unwrap_err(), "not a keytab");
    }

    #[test]
    fn an_rc4_entry_is_skipped_by_name_and_an_aes_entry_is_kept() {
        let rc4 = test_record("EXAMPLE.COM", &["TERMSRV", "desk.example.com"], 3, 23, &[0x22; 16]);
        let aes = test_record("EXAMPLE.COM", &["TERMSRV", "desk.example.com"], 3, AES256_CTS_HMAC_SHA1_96, &KEY256);
        let keytab = parse(&test_file(&[rc4, aes])).unwrap();
        assert_eq!(keytab.entries.len(), 1);
        assert_eq!(keytab.skipped, vec![Skipped { principal: "TERMSRV/desk.example.com@EXAMPLE.COM".to_owned(), enctype: 23, kvno: 3 }]);
        assert_eq!(enctype_name(23), "rc4-hmac");
        assert_eq!(enctype_name(16), "des3-cbc-sha1-kd");
        assert_eq!(enctype_name(18), "aes256-cts-hmac-sha1-96");
        assert_eq!(enctype_name(17), "aes128-cts-hmac-sha1-96");
        assert_eq!(enctype_name(99), "etype 99");
    }

    #[test]
    fn the_newest_key_version_wins_and_aes256_beats_aes128_for_one_name() {
        let name = ["TERMSRV", "desk.example.com"];
        let records = [
            test_record("EXAMPLE.COM", &name, 2, AES256_CTS_HMAC_SHA1_96, &[0x01; 32]),
            test_record("EXAMPLE.COM", &name, 3, AES128_CTS_HMAC_SHA1_96, &KEY128),
            test_record("EXAMPLE.COM", &name, 3, AES256_CTS_HMAC_SHA1_96, &KEY256),
            test_record("EXAMPLE.COM", &["TERMSRV", "DESK"], 3, AES128_CTS_HMAC_SHA1_96, &KEY128),
            test_record("EXAMPLE.COM", &["TERMSRV", "DESK"], 2, AES256_CTS_HMAC_SHA1_96, &[0x02; 32]),
        ];
        let keytab = parse(&test_file(&records)).unwrap();
        assert_eq!(keytab.entries.len(), 5);
        let keys = keytab.service_keys("TERMSRV");
        assert_eq!(keys.len(), 2, "one key per name");
        assert_eq!((keys[0].kvno, keys[0].enctype, keys[0].key.clone()), (3, AES256_CTS_HMAC_SHA1_96, KEY256.to_vec()), "version 3 over 2, AES256 over AES128");
        assert_eq!(keys[1].components[1], "DESK");
        assert_eq!((keys[1].kvno, keys[1].enctype), (3, AES128_CTS_HMAC_SHA1_96), "the newer version wins even when it is the weaker type");
    }

    #[test]
    fn the_32_bit_key_version_overrides_the_8_bit_one_unless_it_is_zero() {
        let name = ["TERMSRV", "desk.example.com"];
        let both = test_record_versions("EXAMPLE.COM", &name, 3, Some(7), AES256_CTS_HMAC_SHA1_96, &KEY256);
        let old_writer = test_record_versions("EXAMPLE.COM", &name, 3, None, AES256_CTS_HMAC_SHA1_96, &KEY256);
        let zero = test_record_versions("EXAMPLE.COM", &name, 3, Some(0), AES256_CTS_HMAC_SHA1_96, &KEY256);
        let keytab = parse(&test_file(&[both, old_writer, zero])).unwrap();
        let versions: Vec<u32> = keytab.entries.iter().map(|e| e.kvno).collect();
        assert_eq!(versions, vec![7, 3, 3]);
    }

    #[test]
    fn holes_are_skipped_and_a_zero_length_ends_the_file() {
        let entry = test_record("EXAMPLE.COM", &["TERMSRV", "desk.example.com"], 3, AES256_CTS_HMAC_SHA1_96, &KEY256);
        let mut file = vec![5, 2];
        file.extend_from_slice(&(-6i32).to_be_bytes());
        file.extend_from_slice(&[0; 6]);
        file.extend_from_slice(&entry);
        file.extend_from_slice(&0i32.to_be_bytes());
        file.extend_from_slice(b"anything after the end marker is not read");
        let keytab = parse(&file).unwrap();
        assert_eq!(keytab.entries.len(), 1);
        assert!(keytab.skipped.is_empty());

        let mut cut_hole = vec![5, 2];
        cut_hole.extend_from_slice(&(-60i32).to_be_bytes());
        cut_hole.extend_from_slice(&[0; 6]);
        assert!(parse(&cut_hole).unwrap_err().contains("cut short"));
    }

    #[test]
    fn a_truncated_or_padded_record_is_handled() {
        let entry = test_record("EXAMPLE.COM", &["TERMSRV", "desk.example.com"], 3, AES256_CTS_HMAC_SHA1_96, &KEY256);
        let body = &entry[4..];

        // A writer that reused a bigger hole: the record is longer than the entry.
        let mut padded = i32::try_from(body.len() + 10).unwrap().to_be_bytes().to_vec();
        padded.extend_from_slice(body);
        padded.extend_from_slice(&[0; 10]);
        let next = test_record("EXAMPLE.COM", &["TERMSRV", "DESK"], 3, AES256_CTS_HMAC_SHA1_96, &KEY256);
        let keytab = parse(&test_file(&[padded, next])).unwrap();
        assert_eq!(keytab.entries.len(), 2, "the reader moves by the record length, not by what it consumed");
        assert_eq!(keytab.entries[0].kvno, 3, "zero padding is not taken for a 32 bit key version");

        // A record that claims more than the file holds.
        let mut cut = entry.clone();
        cut.truncate(entry.len() - 5);
        let err = parse(&test_file(&[cut])).unwrap_err();
        assert!(err.contains("record 1") && err.contains("cut short"), "{err}");

        // A record whose length is right but whose entry is incomplete (the key is missing).
        let mut short = entry[..entry.len() - 36].to_vec();
        let claimed = i32::try_from(short.len() - 4).unwrap().to_be_bytes();
        short[..4].copy_from_slice(&claimed);
        let err = parse(&test_file(&[short])).unwrap_err();
        assert!(err.contains("record 1") && err.contains("ends before the key"), "{err}");

        // A name that is not UTF-8.
        let mut bad_name = entry.clone();
        bad_name[4 + 2 + 2] = 0xFF;
        let err = parse(&test_file(&[bad_name])).unwrap_err();
        assert!(err.contains("not UTF-8"), "{err}");
    }

    #[test]
    fn a_key_of_the_wrong_length_for_its_type_is_an_error() {
        let short256 = test_record("EXAMPLE.COM", &["TERMSRV", "desk.example.com"], 3, AES256_CTS_HMAC_SHA1_96, &KEY128);
        let err = parse(&test_file(&[short256])).unwrap_err();
        assert!(err.contains("record 1") && err.contains("32 byte key"), "{err}");
        let long128 = test_record("EXAMPLE.COM", &["TERMSRV", "desk.example.com"], 3, AES128_CTS_HMAC_SHA1_96, &KEY256);
        let err = parse(&test_file(&[long128])).unwrap_err();
        assert!(err.contains("16 byte key"), "{err}");
        // Other types are not checked: they are skipped whatever their length.
        let odd_rc4 = test_record("EXAMPLE.COM", &["TERMSRV", "desk.example.com"], 3, 23, &[1, 2, 3]);
        assert_eq!(parse(&test_file(&[odd_rc4])).unwrap().skipped.len(), 1);
    }

    #[test]
    fn hostile_bytes_never_panic() {
        let mut huge_data = vec![5, 2, 0, 0, 0, 8, 0, 1, 0xFF, 0xFF, 0, 0, 0, 0];
        huge_data.extend_from_slice(&[0; 2]);
        let mut many_components = vec![5, 2, 0, 0, 0, 6, 0xFF, 0xFF, 0, 0, 0, 0];
        many_components.extend_from_slice(&[0; 2]);
        let cases = vec![
            vec![],
            vec![5],
            vec![5, 2],
            vec![5, 2, 0],
            vec![5, 2, 0, 0],
            vec![5, 2, 0, 0, 0],
            vec![5, 2, 0, 0, 0, 0],
            vec![5, 2, 0, 0, 0, 10],
            vec![5, 2, 0, 0, 0, 1, 0],
            vec![5, 2, 0x7F, 0xFF, 0xFF, 0xFF],
            vec![5, 2, 0x80, 0, 0, 0],
            vec![5, 2, 0xFF, 0xFF, 0xFF, 0xFF],
            vec![5, 2, 0xFF, 0xFF, 0xFF, 0xFF, 0],
            vec![5, 2, 0, 0, 0, 2, 0, 0],
            vec![5, 2, 0, 0, 0, 4, 0, 0, 0, 0],
            huge_data,
            many_components,
            vec![5, 2, 0, 0, 0, 5, 0, 0, 0, 0, 0],
        ];
        for bad in cases {
            let parsed = parse(&bad);
            assert!(parsed.is_err() || parsed.unwrap().entries.is_empty(), "{bad:?}");
        }
        // One good entry followed by garbage: the good entry is not what decides, the error is.
        let good = test_record("EXAMPLE.COM", &["TERMSRV", "desk.example.com"], 3, AES256_CTS_HMAC_SHA1_96, &KEY256);
        let mut file = test_file(&[good]);
        file.extend_from_slice(&[0, 0, 0, 50, 1, 2, 3]);
        assert!(parse(&file).is_err());
    }

    #[test]
    fn debug_output_never_contains_the_key() {
        let key: Vec<u8> = (0..32).map(|i| 0xC0 + i).collect();
        let entry = test_record("EXAMPLE.COM", &["TERMSRV", "desk.example.com"], 3, AES256_CTS_HMAC_SHA1_96, &key);
        let keytab = parse(&test_file(&[entry])).unwrap();
        let shown = format!("{keytab:?} {:?}", keytab.entries[0]);
        assert!(shown.contains("TERMSRV/desk.example.com@EXAMPLE.COM"), "{shown}");
        assert!(shown.contains("kvno: 3"), "{shown}");
        assert!(!shown.contains("192") && !shown.contains("0xc0") && !shown.contains("C0") && !shown.contains("key:"), "{shown}");
    }
}
