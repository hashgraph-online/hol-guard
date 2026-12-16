use super::*;

/// A stream that reads `input` and keeps what is written.
struct Pipe {
    input: io::Cursor<Vec<u8>>,
    written: Vec<u8>,
}

impl Read for Pipe {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.input.read(buffer)
    }
}

impl Write for Pipe {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.written.extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn pipe(input: Vec<u8>) -> Pipe {
    Pipe {
        input: io::Cursor::new(input),
        written: Vec::new(),
    }
}

fn request(code: u32) -> Vec<u8> {
    let mut out = 8u32.to_be_bytes().to_vec();
    out.extend_from_slice(&code.to_be_bytes());
    out
}

#[test]
fn a_startup_after_a_request_for_encryption_reads_its_parameters() {
    let mut input = request(SSL_REQUEST);
    input.extend(startup(&[("user", "reader"), ("database", "orders")]));
    let mut stream = pipe(input);
    let parameters = read_startup(&mut stream).unwrap().unwrap();
    assert_eq!(stream.written, b"N");
    assert_eq!(
        parameters,
        vec![
            ("user".to_owned(), "reader".to_owned()),
            ("database".to_owned(), "orders".to_owned()),
        ]
    );
}

#[test]
fn a_cancel_request_another_version_or_a_bad_length_is_not_a_startup() {
    let mut cancel = 16u32.to_be_bytes().to_vec();
    cancel.extend_from_slice(&80_877_102u32.to_be_bytes());
    cancel.extend_from_slice(&[0u8; 8]);
    assert_eq!(read_startup(&mut pipe(cancel)).unwrap(), None);
    let mut older = startup(&[("user", "reader")]);
    older[4..8].copy_from_slice(&131_072u32.to_be_bytes());
    assert_eq!(read_startup(&mut pipe(older)).unwrap(), None);
    assert_eq!(
        read_startup(&mut pipe(4u32.to_be_bytes().to_vec())).unwrap(),
        None
    );
    // A parameter without its value is malformed.
    let mut unpaired = PROTOCOL.to_be_bytes().to_vec();
    unpaired.extend_from_slice(b"user\0");
    let mut message = ((unpaired.len() + 4) as u32).to_be_bytes().to_vec();
    message.extend(unpaired);
    assert_eq!(read_startup(&mut pipe(message)).unwrap(), None);
    // Encryption is asked for at most twice before the startup.
    let mut repeated = request(SSL_REQUEST);
    repeated.extend(request(GSS_REQUEST));
    repeated.extend(request(SSL_REQUEST));
    repeated.extend(startup(&[("user", "reader")]));
    assert_eq!(read_startup(&mut pipe(repeated)).unwrap(), None);
}

#[test]
fn a_message_over_its_limit_is_never_read_in_part() {
    let query = message(b'Q', b"select 1\0");
    let (kind, body) = read_message(&mut io::Cursor::new(query.clone()), 64).unwrap();
    assert_eq!((kind, body.as_slice()), (b'Q', &b"select 1\0"[..]));
    let over = read_message(&mut io::Cursor::new(query), 4).unwrap_err();
    // The relay holds a frame over the limit, and treats any other error as
    // the box going away.
    assert_eq!(over.kind(), io::ErrorKind::InvalidData);
    let mut short = vec![b'Q'];
    short.extend_from_slice(&3u32.to_be_bytes());
    assert!(read_message(&mut io::Cursor::new(short), 64).is_err());
}

#[test]
fn the_statement_is_the_query_text_or_the_parsed_statement() {
    assert_eq!(statement(b'Q', b"select 1\0"), Some(&b"select 1"[..]));
    assert_eq!(
        statement(b'P', b"named\0select $1\0\0\0"),
        Some(&b"select $1"[..])
    );
    assert_eq!(statement(b'P', b"unterminated"), None);
    assert_eq!(statement(b'B', b"\0\0"), None);
}

#[test]
fn an_error_names_its_code_and_text() {
    let error = error("FATAL", "42501", "held");
    assert_eq!(error[0], b'E');
    let body = &error[5..];
    assert!(body.windows(6).any(|window| window == b"C42501"));
    assert!(body.windows(5).any(|window| window == b"Mheld"));
    assert_eq!(authentication(3), message(b'R', &3u32.to_be_bytes()));
}

#[test]
fn hmac_matches_the_published_vector() {
    // RFC 4231, test case 2.
    assert_eq!(
        hex::encode(hmac(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

#[test]
fn the_scram_exchange_matches_the_published_example() {
    // RFC 7677, section 3.
    let mut exchange = Scram {
        nonce: "rOprNGfwEbeRWgbNEkqO".to_owned(),
        first_bare: "n=user,r=rOprNGfwEbeRWgbNEkqO".to_owned(),
        expected: None,
    };
    let server_first = b"r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,\
s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
    let reply = exchange.respond(server_first, b"pencil").unwrap();
    assert_eq!(
        String::from_utf8(reply).unwrap(),
        "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,\
p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
    );
    assert!(exchange.verify(b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="));
    assert!(!exchange.verify(b"v=AAAA"));
}

#[test]
fn the_password_is_prepared_as_postgresql_prepares_it() {
    let reply = |password: &[u8]| {
        let mut exchange = Scram {
            nonce: "rOprNGfwEbeRWgbNEkqO".to_owned(),
            first_bare: "n=user,r=rOprNGfwEbeRWgbNEkqO".to_owned(),
            expected: None,
        };
        exchange
            .respond(
                b"r=rOprNGfwEbeRWgbNEkqOserver,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
                password,
            )
            .unwrap()
    };
    // A no-break space is stored as a plain space; a soft hyphen is dropped.
    assert_eq!(
        reply("pen cil".as_bytes()),
        reply("pen\u{a0}cil".as_bytes())
    );
    assert_eq!(reply(b"pencil"), reply("pen\u{ad}cil".as_bytes()));
    // What SASLprep refuses, or what is not UTF-8, is hashed as it is.
    assert_ne!(reply(b"pen\x07cil"), reply(b"pencil"));
    assert_ne!(reply(b"pen\xffcil"), reply(b"pencil"));
    assert!(prepare(b"pen\x07cil").is_none());
    assert!(prepare(b"pen\xffcil").is_none());
}

#[test]
fn a_server_nonce_that_does_not_extend_the_exchange_is_refused() {
    let mut exchange = Scram::new().unwrap();
    assert!(exchange.first().starts_with(b"SCRAM-SHA-256\0"));
    // The server's nonce must start with, and add to, the client's.
    let same = format!("r={},s=c2FsdA==,i=4096", exchange.nonce);
    assert!(exchange
        .respond(same.as_bytes(), b"synthetic-pass")
        .is_none());
    assert!(exchange
        .respond(b"r=other,s=c2FsdA==,i=4096", b"synthetic-pass")
        .is_none());
    let rounds = format!("r={}x,s=c2FsdA==,i=0", exchange.nonce);
    assert!(exchange
        .respond(rounds.as_bytes(), b"synthetic-pass")
        .is_none());
    // Nothing was answered, so no server signature is accepted.
    assert!(!exchange.verify(b"v=AAAA"));
}

#[test]
fn a_long_password_is_keyed_by_its_digest_once() {
    let password = [b'p'; 100];
    let salt = b"synthetic-salt";
    let mut first = salt.to_vec();
    first.extend_from_slice(&1u32.to_be_bytes());
    let mut block = hmac(&password, &first);
    let mut expected = block;
    for _ in 1..3 {
        block = hmac(&password, &block);
        expected.iter_mut().zip(block).for_each(|(a, b)| *a ^= b);
    }
    assert_eq!(salted_password(&password, salt, 3), expected);
}
