//! UT-CORE-redact and PT-CORE-redact (`THREAT_MODEL.md` §4.5): the D14 rules on true-positive
//! and false-positive corpora, and their invariants on generated input.
//!
//! Every token-shaped fixture is generated at test time from a fixed seed (CLAUDE.md §3), so the
//! repository holds no realistic-looking credential.

use proptest::prelude::*;

use super::*;

const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const DIGITS: &[u8] = b"0123456789";
const HEX: &[u8] = b"0123456789abcdef";
const BASE62: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const BASE64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE36: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Deterministic generator for fake, test-time fixtures (a 64-bit linear congruential
/// generator with Knuth's MMIX constants).
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(self.0 >> 33).unwrap()
    }

    fn pick(&mut self, alphabet: &[u8]) -> char {
        char::from(alphabet[self.next() % alphabet.len()])
    }

    fn string(&mut self, alphabet: &[u8], len: usize) -> String {
        (0..len).map(|_| self.pick(alphabet)).collect()
    }
}

/// A fake token of `len` characters that cycles upper case, lower case and digits, so it is
/// token-shaped by construction and contains no three letters in a row (no secret-bearing
/// name can hide in it).
fn fake_token(seed: u64, len: usize) -> String {
    let mut lcg = Lcg(seed);
    (0..len)
        .map(|index| lcg.pick([UPPER, LOWER, DIGITS][index % 3]))
        .collect()
}

/// A redactor for a machine whose profiles are `C:\Users\alice`, `C:\Users\bob smith` and
/// `D:\Profiles\carol`, with `C:\Users` as the profiles root.
fn redactor() -> TextRedactor {
    TextRedactor::new(
        [
            r"C:\Users\alice\",
            r"C:\Users\bob smith",
            r"D:\Profiles\carol",
            "",
        ],
        [r"C:\Users"],
    )
}

fn redacted(text: &str) -> String {
    redactor().redact(text)
}

/// Asserts that every `(input, expected)` pair redacts as expected, and that the output is a
/// fixed point.
fn assert_cases(cases: &[(&str, &str)]) {
    let redactor = redactor();
    for (input, expected) in cases {
        let out = redactor.redact(input);
        assert_eq!(&out, expected, "input: {input:?}");
        assert_eq!(redactor.redact(&out), out, "not a fixed point: {input:?}");
    }
}

// ---- Rule 1: profile paths ----------------------------------------------------------------

#[test]
fn known_profiles_become_the_marker_in_every_spelling() {
    assert_cases(&[
        (
            r"C:\Users\alice\Downloads\setup.exe",
            r"%USERPROFILE%\Downloads\setup.exe",
        ),
        (
            "c:/users/ALICE/Desktop/notes.txt",
            "%USERPROFILE%/Desktop/notes.txt",
        ),
        (
            r#"{"path":"C:\\Users\\alice\\AppData"}"#,
            r#"{"path":"%USERPROFILE%\\AppData"}"#,
        ),
        (r"\\?\C:\Users\alice\x.dll", r"\\?\%USERPROFILE%\x.dll"),
        (
            r"\\fileserver\C$\Users\alice\Documents",
            r"\\fileserver\%USERPROFILE%\Documents",
        ),
        (
            r#""C:\Users\bob smith\Documents\plan.docx""#,
            r#""%USERPROFILE%\Documents\plan.docx""#,
        ),
        (
            r"D:\Profiles\carol\.ssh\config",
            r"%USERPROFILE%\.ssh\config",
        ),
        (r"cd C:\Users\alice", "cd %USERPROFILE%"),
        (
            r"copy C:\Users\alice\a.txt C:\Users\bob smith\b.txt",
            r"copy %USERPROFILE%\a.txt %USERPROFILE%\b.txt",
        ),
        (r"--dir=C:\Users\alice\repo", r"--dir=%USERPROFILE%\repo"),
    ]);
}

#[test]
fn unknown_profiles_under_the_root_become_the_marker() {
    assert_cases(&[
        (
            r"C:\Users\dave\AppData\Roaming\app.exe",
            r"%USERPROFILE%\AppData\Roaming\app.exe",
        ),
        // A known profile is matched whole, so a longer name is a different profile.
        (r"C:\Users\alice.old\x", r"%USERPROFILE%\x"),
        (r"C:\Users\ALICES~1\AppData", r"%USERPROFILE%\AppData"),
        // A name that only starts with a shared one is an account of its own: Windows setup
        // leaves `defaultuser0` behind.
        (
            r"C:\Users\defaultuser0\AppData\Local\Temp\x.exe",
            r"%USERPROFILE%\AppData\Local\Temp\x.exe",
        ),
    ]);
}

#[test]
fn shared_profile_folders_and_bare_roots_stay() {
    assert_cases(&[
        (
            r"C:\Users\Public\Desktop\shortcut.lnk",
            r"C:\Users\Public\Desktop\shortcut.lnk",
        ),
        (
            r"C:\Users\Default\NTUSER.DAT",
            r"C:\Users\Default\NTUSER.DAT",
        ),
        (r"C:\Users\Default User\x", r"C:\Users\Default User\x"),
        (r"C:\Users\All Users\x", r"C:\Users\All Users\x"),
        (r"dir C:\Users", r"dir C:\Users"),
        (r"dir C:\Users\", r"dir C:\Users\"),
    ]);
}

#[test]
fn a_dollar_sign_stands_only_for_the_drive_colon() {
    // `\\host\C$\Users\alice` is matched (see above); another character in place of the colon,
    // or a `$` in place of another character, makes a different path.
    assert_cases(&[
        (r"Cx\Users\alice\x", r"Cx\Users\alice\x"),
        (r"$:\Users\alice\x", r"$:\Users\alice\x"),
    ]);
}

#[test]
fn a_profile_inside_a_word_is_not_a_path() {
    assert_cases(&[(r"xC:\Users\alice", r"xC:\Users\alice")]);
}

#[test]
fn further_roots_cover_device_paths() {
    let redactor = TextRedactor::new(
        [r"C:\Users\alice"],
        [r"C:\Users", r"\Device\HarddiskVolume3\Users"],
    );
    assert_eq!(
        redactor.redact(r"\Device\HarddiskVolume3\Users\alice\AppData\x"),
        r"%USERPROFILE%\AppData\x"
    );
}

#[test]
fn the_default_redactor_knows_no_profiles() {
    let redactor = TextRedactor::default();
    assert_eq!(redactor.redact(r"C:\Users\alice\x"), r"C:\Users\alice\x");
    assert_eq!(redactor.redact("--password x"), "--password ****");
}

#[test]
fn long_separator_runs_are_scanned_once() {
    // A crafted command line of the maximum length must not make the profile scan quadratic.
    let redactor = TextRedactor::new(
        [r"\\server\Users\alice"],
        [r"\Device\HarddiskVolume3\Users"],
    );
    // Three times the longest Windows command line, so that a quadratic scan cannot hide in
    // the time limit.
    let text = "\\".repeat(100_000);
    let started = std::time::Instant::now();
    assert_eq!(redactor.redact(&text), text);
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
}

#[test]
fn crafted_text_is_redacted_in_linear_time() {
    // Each text is about three times the longest Windows command line, so that quadratic work
    // or recursion per repetition cannot hide in the time limit.
    let crafted = [
        "://".repeat(100_000),
        "https://a@b/".repeat(25_000),
        "a=".repeat(150_000),
        "-u ".repeat(100_000),
        "/user:\"".repeat(40_000),
        "Cookie=\"".repeat(35_000),
        "--password=".repeat(25_000),
        "C:\\Users\\".repeat(30_000),
        "Ab1".repeat(100_000),
    ];
    let redactor = redactor();
    for text in &crafted {
        let started = std::time::Instant::now();
        let once = redactor.redact(text);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            &text[..12]
        );
        assert_eq!(redactor.redact(&once), once);
    }
}

// ---- Rule 2: URLs ---------------------------------------------------------------------------

#[test]
fn query_strings_fragments_and_user_information_are_masked() {
    assert_cases(&[
        (
            "curl https://example.com/files?sig=abc#part",
            "curl https://example.com/files?****",
        ),
        (
            "git clone https://alice:hunter2@github.com/org/repo.git",
            "git clone https://****@github.com/org/repo.git",
        ),
        (
            "https://example.com/app#access_token=abc",
            "https://example.com/app#****",
        ),
        (
            r#"start "" "https://example.com/?q=1""#,
            r#"start "" "https://example.com/?****""#,
        ),
        (
            "--url=https://example.com/a?token=x",
            "--url=https://example.com/a?****",
        ),
        ("http://[::1]:8080/x?y", "http://[::1]:8080/x?****"),
        // Characters that a URL may not contain but typed ones do still belong to the query.
        (
            "curl https://example.com/?a=1^&b=2|sh 'https://example.com/?c=3'",
            "curl https://example.com/?**** 'https://example.com/?****",
        ),
        ("<https://example.com/?a=b>", "<https://example.com/?****>"),
        ("ftp://user@host/file", "ftp://****@host/file"),
    ]);
}

#[test]
fn tokens_in_url_paths_are_cut_and_identifiers_stay() {
    let telegram = fake_token(1, 35);
    let discord = fake_token(2, 68);
    let slack = fake_token(3, 24);
    let cases = [
        (
            format!("https://api.telegram.org/bot123456789:{telegram}/sendMessage"),
            format!(
                "https://api.telegram.org/bot123456789:{}/sendMessage",
                redact(&telegram)
            ),
        ),
        (
            format!("https://discord.com/api/webhooks/123456789012345678/{discord}"),
            format!(
                "https://discord.com/api/webhooks/123456789012345678/{}",
                redact(&discord)
            ),
        ),
        (
            format!("https://hooks.slack.com/services/T0AAAA1B2/B0CCCC3D4/{slack}"),
            format!(
                "https://hooks.slack.com/services/T0AAAA1B2/B0CCCC3D4/{}",
                redact(&slack)
            ),
        ),
        (
            "https://example.com/login;jsessionid=abc123".to_owned(),
            "https://example.com/login;jsessionid=****".to_owned(),
        ),
    ];
    for (input, expected) in &cases {
        assert_eq!(&redacted(input), expected);
    }
}

#[test]
fn a_url_starts_at_its_separator_whatever_precedes_it() {
    assert_cases(&[
        (
            "curl -xhttp://alice:hunter2@proxy:8080 https://example.com",
            "curl -xhttp://****@proxy:8080 https://example.com",
        ),
        (
            "_https://alice:hunter2@example.com/",
            "_https://****@example.com/",
        ),
        (
            "1https://alice:hunter2@example.com/",
            "1https://****@example.com/",
        ),
        (
            "x.y://alice:hunter2@example.com/?q=1",
            "x.y://****@example.com/?****",
        ),
        ("://alice:hunter2@example.com", "://****@example.com"),
        (
            "https://web.archive.org/web/2020/https://alice:hunter2@example.com/a?b",
            "https://web.archive.org/web/2020/https://****@example.com/a?****",
        ),
        (
            "-u://alice:hunter2@example.com/?q=1",
            "-u://****@example.com/?****",
        ),
        // A secret-bearing name that starts first masks the URL in its value.
        ("--password=https://example.com/", "--password=****"),
        ("/pass://hunter2", "/pass:****"),
    ]);
}

#[test]
fn a_token_glued_to_a_scheme_is_cut_and_the_url_still_masked() {
    let glued = format!("{}https", fake_token(4, 40));
    assert_eq!(
        redacted(&format!("x={glued}://alice:hunter2@host/?token=q")),
        format!("x={}://****@host/?****", redact(&glued))
    );
    assert_eq!(
        redacted(&format!("{glued}://host/")),
        format!("{}://host/", redact(&glued))
    );
    // Glued by a character that cannot be part of a scheme, the scheme stands on its own and
    // is shown. A single letter before `://` is a drive letter and stays part of the run.
    let token = fake_token(31, 40);
    let cut = redact(&format!("{token}_"));
    for scheme in ["https", "git+ssh", "ws"] {
        let input = format!("{token}_{scheme}://host/");
        let expected = format!("{cut}{scheme}://host/");
        assert_cases(&[(input.as_str(), expected.as_str())]);
    }
    let drive = format!("{token}_x");
    let input = format!("{drive}://host/");
    let expected = format!("{}://host/", redact(&drive));
    assert_cases(&[(input.as_str(), expected.as_str())]);
}

// ---- Rule 3: secret-bearing names -----------------------------------------------------------

#[test]
fn values_after_secret_bearing_names_are_masked() {
    assert_cases(&[
        ("--password hunter2", "--password ****"),
        ("--password=hunter2", "--password=****"),
        ("-Password 'hunter 2'", "-Password '****'"),
        ("-Password:$secret", "-Password:****"),
        (
            "cmdkey /add:server /user:alice /pass:hunter2",
            "cmdkey /add:server /user:alice /pass:****",
        ),
        (
            "wmic /node:host /user:admin /password:hunter2 process list",
            "wmic /node:host /user:admin /password:**** process list",
        ),
        (
            "schtasks /create /tn Updater /ru alice /rp hunter2",
            "schtasks /create /tn Updater /ru alice /rp ****",
        ),
        (
            "plink.exe -ssh -pw hunter2 host",
            "plink.exe -ssh -pw **** host",
        ),
        ("setx GITHUB_TOKEN value123", "setx GITHUB_TOKEN ****"),
        (
            "set AWS_SECRET_ACCESS_KEY=abc&& echo done",
            "set AWS_SECRET_ACCESS_KEY=****&& echo done",
        ),
        (
            r#"{"password":"hunter2","user":"bob"}"#,
            r#"{"password":"****","user":"bob"}"#,
        ),
        ("api_key: abc123", "api_key: ****"),
        ("client_secret = abc", "client_secret = ****"),
        (
            "Server=db;User Id=sa;Password=hunter2;Encrypt=true",
            "Server=db;User Id=sa;Password=****;Encrypt=true",
        ),
        (
            "DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=abc/def+==;EndpointSuffix=core.windows.net",
            "DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=****;EndpointSuffix=core.windows.net",
        ),
        (
            "openssl rsa -passin pass:hunter2",
            "openssl rsa -passin pass:****",
        ),
        (
            "wallet --mnemonic \"abandon abandon about\"",
            "wallet --mnemonic \"****\"",
        ),
        ("--seed-phrase=abandon", "--seed-phrase=****"),
        ("--build-arg=NPM_TOKEN=abc", "--build-arg=NPM_TOKEN=****"),
        ("$env:NPM_TOKEN=\"abc\"", "$env:NPM_TOKEN=\"****\""),
        ("PHPSESSID=abc; path=/", "PHPSESSID=****; path=/"),
        // A whole name that is a secret-bearing ending counts too: Django's session cookie.
        ("sessionid=abc123; path=/", "sessionid=****; path=/"),
        // Short endings count in longer names, after a separator or run on.
        (
            "docker run -e RABBITMQ_DEFAULT_PASS=hunter2 rabbitmq",
            "docker run -e RABBITMQ_DEFAULT_PASS=**** rabbitmq",
        ),
        (
            "keytool -genkeypair -keystore ks.jks -storepass hunter2 -keypass hunter2",
            "keytool -genkeypair -keystore ks.jks -storepass **** -keypass ****",
        ),
        (
            "npm config set //registry.npmjs.org/:_auth=dXNlcjpwYXNz",
            "npm config set //registry.npmjs.org/:_auth=****",
        ),
        (
            r#"{"proxyAuth":"alice:hunter2"}"#,
            r#"{"proxyAuth":"****"}"#,
        ),
        ("ADMIN_PIN=1234", "ADMIN_PIN=****"),
        ("bindpw=hunter2", "bindpw=****"),
        ("jwt_sig=abc", "jwt_sig=****"),
        // Accepted false positives (`THREAT_MODEL.md` §4.5): the pass number of a two-pass
        // encoder, and ordinary words that end in a short secret-bearing name.
        (
            "ffmpeg -i in.mp4 -pass 1 -f null NUL",
            "ffmpeg -i in.mp4 -pass **** -f null NUL",
        ),
        ("bypass=1 spin=3", "bypass=**** spin=****"),
        // Accepted false positive (`THREAT_MODEL.md` §4.5): a Windows session number.
        (
            "wmic process where SessionId=1 get Name",
            "wmic process where SessionId=**** get Name",
        ),
        // A password with characters that end a value elsewhere is masked whole.
        ("--password=a)b,c'd", "--password=****"),
        ("--password=\"\"", "--password=\"\""),
        ("--password=\"unclosed\nnext", "--password=\"****\nnext"),
    ]);
}

#[test]
fn authorization_values_keep_their_scheme() {
    let token = fake_token(5, 40);
    assert_eq!(
        redacted(&format!(
            "curl -H \"Authorization: Bearer {token}\" https://api.example.com"
        )),
        "curl -H \"Authorization: Bearer ****\" https://api.example.com"
    );
    assert_cases(&[
        (
            "Proxy-Authorization: Basic dXNlcjpwYXNz",
            "Proxy-Authorization: Basic ****",
        ),
        ("Authorization:Bearer\tabc", "Authorization:Bearer\t****"),
        ("Authorization: abc123", "Authorization: ****"),
        ("Authorization: Basic", "Authorization: ****"),
        ("Authorization: \"Bearer abc\"", "Authorization: \"****\""),
        (
            "Authorization: Digest username=\"alice\", response=\"abc\"\nnext",
            "Authorization: Digest ****\nnext",
        ),
        ("log: Bearer abc.def", "log: Bearer ****"),
    ]);
}

#[test]
fn a_scheme_after_another_secret_bearing_name_is_masked_with_its_credential() {
    assert_cases(&[
        (
            "curl -H \"X-Auth: Basic dXNlcjpwYXNz\" https://example.com",
            "curl -H \"X-Auth: **** ****\" https://example.com",
        ),
        ("token: Bearer abc def", "token: **** ****"),
        ("--token Bearer\tabc\nnext", "--token ****\t****\nnext"),
        // A quoted credential is masked up to its closing quote.
        (
            "token: Bearer \"abc def\" more",
            "token: **** \"****\" more",
        ),
        (
            "X-Auth: Digest username=\"alice\", response=\"abc\"",
            "X-Auth: **** ****",
        ),
        // Without a blank after it, the word is the whole value.
        ("--token Bearer", "--token ****"),
        ("--token \"Bearer abc\" -v", "--token \"****\" -v"),
    ]);
}

#[test]
fn rp_counts_only_as_a_whole_name() {
    assert_cases(&[
        ("/RP hunter2", "/RP ****"),
        ("corp=contoso", "corp=contoso"),
        ("--webauthn-rp example.com", "--webauthn-rp example.com"),
    ]);
}

#[test]
fn cookie_lists_are_masked_to_the_end_of_the_line() {
    assert_cases(&[
        ("Cookie: SID=abc; HSID=def\nnext", "Cookie: ****\nnext"),
        ("Cookie: a=1; b=\"x y\"; c=3", "Cookie: ****"),
        (
            "curl -H \"Cookie: a=1; b=2\" https://example.com",
            "curl -H \"Cookie: ****\" https://example.com",
        ),
        (
            "curl --cookie \"a=1; b=2\" https://example.com",
            "curl --cookie \"****\" https://example.com",
        ),
        ("Set-Cookie: id=abc; Path=/; HttpOnly", "Set-Cookie: ****"),
        (r#"{"cookie":"a=1; b=2"}"#, r#"{"cookie":"****"}"#),
        // An empty value has nothing to mask.
        ("Cookie:\nHost: example.com", "Cookie:\nHost: example.com"),
    ]);
}

#[test]
fn user_password_pairs_keep_the_user() {
    let token = format!("ghp_{}", fake_token(6, 36));
    assert_cases(&[
        (
            "curl -u alice:hunter2 https://example.com",
            "curl -u alice:**** https://example.com",
        ),
        ("curl --user=alice:hunter2", "curl --user=alice:****"),
        ("curl -U \"bob:pass word\"", "curl -U \"bob:****\""),
        ("--proxy-user bob:pw", "--proxy-user bob:****"),
        ("net use Z: /user:alice", "net use Z: /user:alice"),
        (
            "curl -u alice https://example.com",
            "curl -u alice https://example.com",
        ),
        // Without a switch, `user` is an ordinary word: in Docker Compose, `user: "1000:1000"`
        // is a user and a group ID.
        ("user: \"1000:1000\"", "user: \"1000:1000\""),
    ]);
    assert_eq!(
        redacted(&format!("curl -u {token}: https://api.github.com")),
        format!("curl -u {}: https://api.github.com", redact(&token))
    );
}

#[test]
fn a_switch_after_a_secret_bearing_switch_is_not_its_value() {
    assert_cases(&[
        ("mysql --password -u root", "mysql --password -u root"),
        ("--token --verbose", "--token --verbose"),
    ]);
}

#[test]
fn secret_bearing_words_in_prose_mask_nothing_without_a_separator() {
    assert_cases(&[
        ("the password is wrong", "the password is wrong"),
        ("Enter password: ", "Enter password: "),
        ("rotate the key", "rotate the key"),
        (
            "--keyfile C:\\k.pem --key-size 4096",
            "--keyfile C:\\k.pem --key-size 4096",
        ),
        ("--token-file C:\\t.txt", "--token-file C:\\t.txt"),
        ("--password-stdin", "--password-stdin"),
        // A path named like a secret is not a switch with a value.
        ("openssl pkey -in /key.pem", "openssl pkey -in /key.pem"),
    ]);
}

// ---- Rule 4: token-shaped runs --------------------------------------------------------------

#[test]
fn tokens_with_documented_prefixes_are_cut() {
    let mut lcg = Lcg(7);
    let tokens = [
        format!("ghp_{}", fake_token(8, 36)),
        format!("github_pat_{}", fake_token(9, 82)),
        format!(
            "AKIA{}",
            lcg.string(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)
        ),
        format!("xoxb-1234567890-1234567890-{}", fake_token(10, 24)),
        format!("sk-proj-{}", fake_token(11, 48)),
        format!("glpat-{}", fake_token(12, 20)),
        format!("npm_{}", fake_token(13, 36)),
        format!("hf_{}", fake_token(14, 34)),
        format!("AIza{}", fake_token(15, 35)),
        format!("eyJ{}", fake_token(16, 30)),
    ];
    for token in &tokens {
        assert!(is_token_shaped(token), "{token} is a token");
        let text = format!("tool --flag {token} --next");
        assert_eq!(
            redacted(&text),
            format!("tool --flag {} --next", redact(token))
        );
    }
}

#[test]
fn random_runs_are_cut_by_their_shape() {
    let mut lcg = Lcg(17);
    let base64_secret = format!(
        "{}/{}+{}",
        fake_token(18, 13),
        fake_token(19, 13),
        fake_token(20, 14)
    );
    let hex_key = lcg.string(HEX, 64);
    let tokens = [
        fake_token(21, 20),
        base64_secret,
        hex_key.clone(),
        format!("0x{hex_key}"),
        hex_key.to_uppercase(),
    ];
    for token in &tokens {
        assert!(is_token_shaped(token), "{token} is a token");
        assert_eq!(
            redacted(&format!("x {token} y")),
            format!("x {} y", redact(token))
        );
    }
}

#[test]
fn a_jwt_is_cut_part_by_part() {
    let (header, payload, signature) = (
        format!("eyJ{}", fake_token(22, 17)),
        format!("eyJ{}", fake_token(23, 40)),
        fake_token(24, 43),
    );
    assert_eq!(
        redacted(&format!("{header}.{payload}.{signature}")),
        format!(
            "{}.{}.{}",
            redact(&header),
            redact(&payload),
            redact(&signature)
        )
    );
}

#[test]
fn a_name_before_a_token_stays() {
    let token = format!("ghp_{}", fake_token(25, 36));
    assert_eq!(
        redacted(&format!("--foo=AKIA{}", fake_token(26, 16).to_uppercase())),
        format!(
            "--foo={}",
            redact(&format!("AKIA{}", fake_token(26, 16).to_uppercase()))
        )
    );
    assert_eq!(
        redacted(&format!("user={token}")),
        format!("user={}", redact(&token))
    );
}

#[test]
fn a_token_shaped_run_is_cut_even_when_it_ends_in_a_name() {
    // Rule 4 cuts the run; rule 3 would copy it into the output as the name of a masked value.
    // What follows `=` is then judged on its own.
    let run = format!("{}Key", fake_token(32, 40));
    let input = format!("{run}=abc");
    let expected = format!("{}=abc", redact(&run));
    assert_cases(&[(input.as_str(), expected.as_str())]);
}

#[test]
fn identifiers_are_recognised_exactly() {
    assert!(is_uuid("5f2b8c3e-1d4a-4e6b-9c7d-0a1b2c3d4e5f"));
    // One character short, or the right length without the dashes in place.
    assert!(!is_uuid("5f2b8c3e-1d4a-4e6b-9c7d-0a1b2c3d4e5"));
    assert!(!is_uuid("5f2b8c3e_1d4a_4e6b_9c7d_0a1b2c3d4e5f"));
    // A token as long as a UUID is still a token.
    assert!(is_token_shaped(&fake_token(33, 36)));
    assert!(is_sid("S-1-5-18"));
    assert!(is_sid("s-1-5-21-3623811015-3361044348-30300820-1013"));
    assert!(!is_sid("S-1-"));
    assert!(!is_sid("X-1-5-21-3623811015-3361044348-30300820-1013"));
    assert!(!is_sid("S-1-5-21-3623811015-3361044348-30300820-x013"));
}

/// How many of 10,000 random tokens without a name or a known prefix the shape rule
/// recognises. `THREAT_MODEL.md` §4.5 quotes these rates; the generator is seeded, so they are
/// exact.
#[test]
fn recall_on_random_tokens() {
    let recall = |alphabet: &[u8], len: usize| {
        let mut lcg = Lcg(27);
        (0..10_000)
            .filter(|_| is_token_shaped(&lcg.string(alphabet, len)))
            .count()
    };
    let measured = [
        (
            recall(BASE62, 20),
            recall(BASE62, 40),
            recall(BASE64, 20),
            recall(BASE64, 40),
        ),
        (
            recall(HEX, 32),
            recall(HEX, 64),
            recall(BASE36, 32),
            recall(BASE36, 64),
        ),
        (
            recall(BASE32, 32),
            recall(BASE32, 64),
            recall(HEX, 31),
            recall(BASE62, 19),
        ),
    ];
    assert_eq!(
        measured,
        [
            (9_804, 9_994, 9_747, 9_993),
            (10_000, 10_000, 9_719, 9_977),
            (8_012, 9_236, 0, 0),
        ]
    );
}

#[test]
fn single_case_runs_need_length_and_digits() {
    let mut lcg = Lcg(28);
    assert!(!is_token_shaped(&lcg.string(HEX, 31)));
    assert!(!is_token_shaped(&lcg.string(LOWER, 40)));
    assert!(!is_token_shaped(&lcg.string(UPPER, 40)));
    assert!(!is_token_shaped(&lcg.string(DIGITS, 40)));
    // Words with an occasional digit alternate too rarely.
    assert!(!is_token_shaped(
        "x64-windows-static-md-release-v143-14-38-33130"
    ));
    assert!(!is_token_shaped(
        "amd64_microsoft-windows-shell32_31bf3856ad364e35_10"
    ));
}

// ---- False positives ------------------------------------------------------------------------

#[test]
fn ordinary_windows_text_is_unchanged() {
    let corpus = [
        r"C:\Windows\System32\svchost.exe -k netsvcs -p -s Schedule",
        r#""C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE" /n "C:\Users\Public\Documents\report.docx""#,
        "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File script.ps1",
        r"HKCR\CLSID\{0002DF01-0000-0000-C000-000000000046}\InprocServer32",
        r"HKU\S-1-5-21-3623811015-3361044348-30300820-1013\Software\Microsoft\Windows\CurrentVersion\Run",
        r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.10351.0_x64__8wekyb3d8bbwe\wt.exe",
        r"C:\Windows\WinSxS\amd64_microsoft.windows.common-controls_6595b64144ccf1df_6.0.19041.1110_none_60b5254171f9507e\comctl32.dll",
        "https://www.microsoft.com/en-us/windows",
        r#"msiexec.exe /i "C:\Users\Public\Downloads\app.msi" /qn"#,
        "rundll32.exe shell32.dll,Control_RunDLL desk.cpl,,0",
        "Get-CimInstance -ClassName Win32_ComputerSystem",
        "Microsoft-Windows-Sysmon/Operational",
        "version 10.0.19045.4529 built 2026-12-14T08:30:00Z",
        "alice@example.com",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "5f2b8c3e-1d4a-4e6b-9c7d-0a1b2c3d4e5f",
        r"npm_config_cache=C:\npm-cache",
        "python -c \"from huggingface_hub import hf_hub_download\"",
        "pip install sk-learn-intelex",
        "chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html",
        "ssh -p 22 alice@example.com",
        "net user alice /add",
        r"mongod --noauth --dbpath C:\data\db",
        "HandBrakeCLI --two-pass --turbo -i in.mkv -o out.mp4",
        r#""C:\Program Files\KeePass Password Safe 2\KeePass.exe" C:\Users\Public\db.kdbx"#,
        "sc.exe config WardenSvc start= auto",
        "tab\tseparated\nlines",
    ];
    let redactor = redactor();
    for text in corpus {
        assert_eq!(redactor.redact(text), text);
    }
}

// ---- Rule 5: unsafe characters --------------------------------------------------------------

#[test]
fn unsafe_characters_are_written_as_escapes() {
    assert_cases(&[
        ("invoice\u{202E}fdp.exe", "invoice<U+202E>fdp.exe"),
        ("echo \u{1b}[2J", "echo <U+001B>[2J"),
        ("a\r\nb", "a\nb"),
        ("a\rb", "a<U+000D>b"),
        ("nul\0byte", "nul<U+0000>byte"),
        ("c1\u{9b}31m", "c1<U+009B>31m"),
        ("isolate\u{2066}x\u{2069}", "isolate<U+2066>x<U+2069>"),
        (
            "https://example.com/a\u{202E}b",
            "https://example.com/a<U+202E>b",
        ),
        ("--password=ab\u{202E}cd", "--password=****"),
        ("--password=a\u{1b}b c", "--password=**** c"),
        ("--password=a\rb c", "--password=**** c"),
        ("-u a\u{1b}b:pw", "-u a<U+001B>b:****"),
        ("Cookie: a=\u{1b}1", "Cookie: ****"),
    ]);
}

// ---- Properties -----------------------------------------------------------------------------

/// Fragments of command lines, URLs, paths and values that the generated texts are built
/// from.
fn fragment() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("--password".to_owned()),
        Just("-u".to_owned()),
        Just("Bearer".to_owned()),
        Just("Authorization:".to_owned()),
        Just("Cookie:".to_owned()),
        Just("GITHUB_TOKEN".to_owned()),
        Just("token=".to_owned()),
        Just("\"secret\":".to_owned()),
        Just("https://".to_owned()),
        Just("://".to_owned()),
        Just("?".to_owned()),
        Just("#".to_owned()),
        Just("@".to_owned()),
        Just("C:\\Users\\".to_owned()),
        Just("\\".to_owned()),
        Just("/".to_owned()),
        Just("\"".to_owned()),
        Just("'".to_owned()),
        Just("=".to_owned()),
        Just(":".to_owned()),
        Just(";".to_owned()),
        Just("<".to_owned()),
        Just("\r\n".to_owned()),
        Just("\u{1b}".to_owned()),
        Just("\u{202E}".to_owned()),
        Just("ghp_".to_owned()),
        Just("****".to_owned()),
        Just("%USERPROFILE%".to_owned()),
        Just("/user:".to_owned()),
        Just("Cookie=".to_owned()),
        Just("Digest ".to_owned()),
        Just("=\"".to_owned()),
        Just("|".to_owned()),
        Just("&".to_owned()),
        Just("`".to_owned()),
        "[ \t\n]{1,3}",
        "[A-Za-z0-9_+/=.-]{1,40}",
        any::<String>(),
    ]
}

fn text() -> impl Strategy<Value = String> {
    proptest::collection::vec(fragment(), 0..16).prop_map(|parts| parts.concat())
}

/// Texts built from a few short pieces only, so that names, separators, quotes, URLs and
/// tokens meet each other far more often than in [`text`].
fn dense_text() -> impl Strategy<Value = String> {
    let mut pieces: Vec<String> = [
        "-u",
        "--",
        "/",
        ":",
        "//",
        "=",
        "\"",
        "'",
        "|",
        ";",
        "?",
        "#",
        "@",
        " ",
        "\n",
        "*",
        "_",
        "-",
        ".",
        "x",
        "1",
        "token",
        "pw",
        "pass",
        "user",
        "Cookie",
        "Bearer",
        "Basic",
        "Authorization",
        "https",
        "C:\\Users\\",
    ]
    .map(str::to_owned)
    .to_vec();
    pieces.extend([fake_token(29, 21), format!("ghp_{}", fake_token(30, 10))]);
    let piece = proptest::sample::select(pieces);
    proptest::collection::vec(piece, 0..24).prop_map(|parts| parts.concat())
}

/// A secret that a value can hold unquoted: it starts with a letter or digit and has no
/// character that ends a value or a URL, nor `*`, which the mask is made of.
fn secret() -> impl Strategy<Value = String> {
    "[A-Za-z0-9][A-Za-z0-9!#$%()+,./:=?@^_{}~'\\[\\]-]{7,24}"
}

/// A password that a URL can carry in its user information without percent-encoding.
fn userinfo_password() -> impl Strategy<Value = String> {
    "[A-Za-z0-9][A-Za-z0-9!$%'()+,.:=_~-]{7,24}"
}

proptest! {
    #[test]
    fn output_is_echo_safe(input in text()) {
        let out = redactor().redact(&input);
        prop_assert!(
            out.chars().all(|ch| ch == '\n' || ch == '\t' || !is_unsafe_to_echo(ch)),
            "unsafe output {:?}",
            out
        );
    }

    #[test]
    fn redaction_is_idempotent(input in text()) {
        let redactor = redactor();
        let once = redactor.redact(&input);
        prop_assert_eq!(redactor.redact(&once), once);
    }

    #[test]
    fn redaction_of_dense_text_is_idempotent(input in dense_text()) {
        let redactor = redactor();
        let once = redactor.redact(&input);
        prop_assert_eq!(redactor.redact(&once), once);
    }

    #[test]
    fn arbitrary_strings_are_handled(input in any::<String>()) {
        let redactor = redactor();
        let once = redactor.redact(&input);
        prop_assert_eq!(redactor.redact(&once), once);
    }

    #[test]
    fn profile_names_never_survive(
        name in "zq[a-z]{3,10}( zx[a-z]{2,6})?",
        before in text(),
        after in text(),
        separator in prop_oneof![Just("\\"), Just("/"), Just("\\\\")],
    ) {
        let redactor = TextRedactor::new([format!(r"C:\Users\{name}")], [r"C:\Users"]);
        let path = format!("C:{separator}Users{separator}{name}{separator}file.txt");
        let out = redactor.redact(&format!("{before} {path} {after}"));
        for word in name.split(' ') {
            prop_assert!(!out.contains(word), "{:?} survived in {:?}", word, out);
        }
    }

    /// The named value starts a line. On the same line, a name left without its value by the
    /// text before it takes the next word as that value (`"secret": --password x` masks
    /// `--password`); `values_after_secret_bearing_names_are_masked` covers same-line text.
    #[test]
    fn named_secrets_never_survive(
        before in text(),
        after in text(),
        secret in secret(),
        password in userinfo_password(),
        glued in "[A-Za-z0-9_+=~%/-]{0,6}",
        form in 0_usize..13,
    ) {
        let (value, hidden) = match form {
            0 => (format!("--password {secret}"), &secret),
            1 => (format!("/pass:{secret}"), &secret),
            2 => (format!("api_key={secret}"), &secret),
            3 => (format!("\"client_secret\": \"{secret}\""), &secret),
            4 => (format!("Authorization: Bearer {secret}"), &secret),
            5 => (format!("Cookie: session={secret}"), &secret),
            6 => (format!("curl -u alice:{secret}"), &secret),
            7 => (format!("https://example.com/path?code={secret}"), &secret),
            8 => (format!("{glued}https://alice:{password}@example.com/"), &password),
            9 => (format!("RABBITMQ_DEFAULT_PASS={secret}"), &secret),
            10 => (format!("X-Auth: Basic {secret}"), &secret),
            11 => (format!("token: Bearer \"{secret}\""), &secret),
            _ => (format!("SECRET_KEY {secret}"), &secret),
        };
        let out = redactor().redact(&format!("{before}\n{value} {after}"));
        prop_assert!(!out.contains(hidden.as_str()), "{:?} survived in {:?}", hidden, out);
    }

    #[test]
    fn prefixed_tokens_never_survive(
        before in text(),
        after in text(),
        prefix in proptest::sample::select(TOKEN_PREFIXES.to_vec()),
        tail in "[A-Za-z0-9]{7,40}[A-Z0-9]",
    ) {
        let token = format!("{prefix}{tail}");
        let out = redactor().redact(&format!("{before} {token} {after}"));
        prop_assert!(!out.contains(&tail), "{:?} survived in {:?}", token, out);
    }
}
