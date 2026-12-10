// Plain-assert unit tests for the parts of ps-sshd that do not need a live
// SSH peer: encodings, authorized_keys parsing, config parsing, audit lines,
// and key material round-trips. No framework on purpose.
#include "authz.h"
#include "audit.h"
#include "bridge.h"
#include "config.h"
#include "sftp_ops.h"
#include "sftp_path.h"
#include "util.h"

#include <windows.h>

#include <libssh/sftp.h>

#include <chrono>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <string>
#include <vector>

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond)                                                        \
    do {                                                                   \
        ++g_checks;                                                        \
        if (!(cond)) {                                                     \
            ++g_failures;                                                 \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
        }                                                                  \
    } while (0)

#define CHECK_EQ(a, b)                                                     \
    do {                                                                   \
        ++g_checks;                                                        \
        auto va = (a);                                                     \
        auto vb = (b);                                                     \
        if (!(va == vb)) {                                                 \
            ++g_failures;                                                  \
            std::printf("FAIL %s:%d: %s != %s\n", __FILE__, __LINE__, #a, \
                        #b);                                              \
        }                                                                  \
    } while (0)

using namespace psshd;

static void test_base64() {
    CHECK_EQ(base64_encode(std::string("Hello, World!")), std::string("SGVsbG8sIFdvcmxkIQ=="));
    CHECK_EQ(base64_encode(std::string("f")), std::string("Zg=="));
    CHECK_EQ(base64_encode(std::string("fo")), std::string("Zm8="));
    CHECK_EQ(base64_encode(std::string("foo")), std::string("Zm9v"));
    CHECK_EQ(base64_encode(reinterpret_cast<const unsigned char*>("f"), 1), std::string("Zg=="));
    std::vector<unsigned char> dec = base64_decode("SGVsbG8sIFdvcmxkIQ==");
    CHECK_EQ(std::string(dec.begin(), dec.end()), std::string("Hello, World!"));
    CHECK(base64_decode("not!!base64").empty());
}

static void test_encoded_command() {
    // known-good vector produced by [Convert]::ToBase64String(Unicode.GetBytes(...))
    CHECK_EQ(encoded_command("Write-Output hi"), std::string("VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIABoAGkA"));
    CHECK_EQ(encoded_command(""), std::string(""));
    // utf-8 multibyte must survive the utf16 round trip (explicit bytes: MSVC
    // would otherwise re-encode narrow literals for the ANSI code page)
    std::string cmd = std::string("Write-Output ") + "\xC3\xA9\xE4\xB8\x96";
    std::string enc = encoded_command(cmd);
    std::vector<unsigned char> raw = base64_decode(enc);
    CHECK_EQ(raw.size() % 2, 0u);
    std::wstring w(reinterpret_cast<const wchar_t*>(raw.data()), raw.size() / sizeof(wchar_t));
    CHECK(w.find(L'\u00e9') != std::wstring::npos);
    CHECK(w.find(L'\u4e16') != std::wstring::npos);
}

static void test_ssh_wire() {
    std::string f = ssh_string_field("abc");
    CHECK_EQ(f.size(), 7u);
    CHECK_EQ((unsigned char)f[0], 0u);
    CHECK_EQ((unsigned char)f[3], 3u);
    CHECK_EQ(f.substr(4), std::string("abc"));
}

static void test_authz_parse() {
    std::string text =
        "# comment line\n"
        "\n"
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHQKBML2J7+kC7TGA8uJhjL5I4E5J0vKtK5s8s9vJkL4 user@host\n"
        "no-pty,no-port-forwarding ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHQKBML2J7+kC7TGA8uJhjL5I4E5J0vKtK5s8s9vJkL5 optioned\n"
        "garbage-without-blob\n"
        "ssh-rsa\n";
    std::vector<AuthorizedKey> keys = parse_authorized_keys(text);
    CHECK_EQ(keys.size(), 2u);
    if (keys.size() == 2) {
        CHECK_EQ(keys[0].key_type, std::string("ssh-ed25519"));
        CHECK_EQ(keys[0].comment, std::string("user@host"));
        CHECK(keys[0].options.empty());
        CHECK_EQ(keys[1].key_type, std::string("ssh-ed25519"));
        CHECK(keys[1].options.find("no-pty") != std::string::npos);
        CHECK_EQ(keys[1].comment, std::string("optioned"));
    }
    // serialize -> parse round trips the blob
    if (keys.size() == 2) {
        std::vector<AuthorizedKey> again = parse_authorized_keys(serialize_authorized_key(keys[1]));
        CHECK_EQ(again.size(), 1u);
        if (again.size() == 1) CHECK_EQ(again[0].blob_b64, keys[1].blob_b64);
    }
    // key_blob_matches compares base64 of the wire blob
    AuthorizedKey k;
    k.key_type = "ssh-ed25519";
    std::string raw_blob = "\x00\x00\x00\x0bssh-ed25519";
    k.blob_b64 = base64_encode(raw_blob);
    CHECK(key_blob_matches(k, raw_blob));
    CHECK(!key_blob_matches(k, raw_blob + "x"));
}

static void test_config() {
    {
        const char* argv[] = {"ps-sshd", "serve", "--port", "2223", "--bind", "127.0.0.1"};
        Config cfg = parse_config(6, const_cast<char**>(argv));
        CHECK(cfg.error.empty());
        CHECK_EQ(cfg.mode, std::string("serve"));
        CHECK_EQ(cfg.port, 2223);
        CHECK_EQ(cfg.bind, std::string("127.0.0.1"));
    }
    {
        const char* argv[] = {"ps-sshd", "frobnicate"};
        Config cfg = parse_config(2, const_cast<char**>(argv));
        CHECK(!cfg.error.empty());
    }
    {
        const char* argv[] = {"ps-sshd", "serve", "--port", "0"};
        Config cfg = parse_config(3, const_cast<char**>(argv));
        CHECK(!cfg.error.empty());
    }
    {
        const char* argv[] = {"ps-sshd", "serve", "--port"};
        Config cfg = parse_config(3, const_cast<char**>(argv));
        CHECK(!cfg.error.empty());
    }
    {
        const char* argv[] = {"ps-sshd", "status", "--weird"};
        Config cfg = parse_config(3, const_cast<char**>(argv));
        CHECK(cfg.error.empty());
        CHECK_EQ(cfg.warnings.size(), 1u);
    }
}

static void test_audit_line() {
    AuditFields fields{{"user", "ops\"weird\n"}, {"exit_code", "0"}};
    std::string line = audit_format_line("2026-01-01T00:00:00", "exec_request", fields);
    CHECK(line.find("\"ts\":\"2026-01-01T00:00:00\"") != std::string::npos);
    CHECK(line.find("\"event\":\"exec_request\"") != std::string::npos);
    CHECK(line.find("\\\"") != std::string::npos); // quote escaped
    CHECK(line.find("\\n") != std::string::npos);  // newline escaped
    CHECK(line.back() == '\n');
}

static void test_key_material() {
    KeyPairPem pair;
    std::string err;
    CHECK(generate_ed25519("test comment", pair, err));
    CHECK(pair.private_pem.find("BEGIN PRIVATE KEY") != std::string::npos);
    CHECK(pair.public_openssh_line.rfind("ssh-ed25519 ", 0) == 0);
    CHECK(pair.public_openssh_line.find("test comment") != std::string::npos);
    CHECK(!pair.wire_blob.empty());

    KeyPairPem reload;
    CHECK(load_ed25519_pem(pair.private_pem, reload, err));
    CHECK_EQ(reload.wire_blob, pair.wire_blob);
    CHECK_EQ(reload.public_openssh_line.substr(0, pair.public_openssh_line.find(' ')),
             pair.public_openssh_line.substr(0, pair.public_openssh_line.find(' ')));

    KeyPairPem bad;
    CHECK(!load_ed25519_pem("not a pem", bad, err));
    CHECK(!err.empty());
}

static void test_translate_shell_line() {
    // sentinel rewritten, exit code carried by the marker
    CHECK_EQ(translate_shell_line("echo CTL_MCP_42_END%errorlevel%"),
             std::string("Write-Output ('CTL_MCP_42_END' + [int]$LASTEXITCODE)\n"));
    // single quote in the marker token must be doubled ('' in PowerShell),
    // otherwise it terminates the literal and breaks the parse (F10)
    CHECK_EQ(translate_shell_line("echo O'Brien_END%errorlevel%"),
             std::string("Write-Output ('O''Brien_END' + [int]$LASTEXITCODE)\n"));
    // multiple quotes: doubled individually
    CHECK_EQ(translate_shell_line("echo a'b'c_END%errorlevel%"),
             std::string("Write-Output ('a''b''c_END' + [int]$LASTEXITCODE)\n"));
    // non-shape lines pass through with a newline
    CHECK_EQ(translate_shell_line("Get-Date"), std::string("Get-Date\n"));
    CHECK_EQ(translate_shell_line("echo not-a-sentinel"), std::string("echo not-a-sentinel\n"));
}

static void test_stderr_decoder() {
    // ---- whole-buffer form (exec path) ----
    CHECK_EQ(demangle_clixml("plain _x0041_ text"), std::string("plain A text"));
    CHECK_EQ(demangle_clixml("&amp;&lt;&gt;&quot;&apos;"), std::string("&<>\"'"));
    CHECK_EQ(demangle_clixml("_x00G1_"), std::string("_x00G1_"));   // invalid hex: passthrough
    CHECK_EQ(demangle_clixml("tail _x00"), std::string("tail _x00")); // truncated at end: literal
    // UTF-8 multibyte passes through untouched around a decoded escape
    CHECK_EQ(demangle_clixml("h\xC3\xA9llo _x0041_ w\xC3\xB6rld"),
             std::string("h\xC3\xA9llo A w\xC3\xB6rld"));
    // CLIXML error record flattened to plain lines (trailing \r\n trimmed,
    // other content - including a trailing space - preserved)
    CHECK_EQ(demangle_clixml("<Objs Version=\"1.1.0.1\"><S S=\"Error\">boom _x000D__x000A_</S></Objs>"),
             std::string("boom \r\n"));

    // ---- stateful form (shell stderr path) ----
    ShellStderrDecoder d;
    CHECK_EQ(d.feed("pre_x00"), std::string("pre"));        // partial escape held back
    CHECK_EQ(d.feed("41X post"), std::string("AX post"));   // completes across feeds
    CHECK_EQ(d.feed("a&am"), std::string("a"));             // partial entity held back
    CHECK_EQ(d.feed("p;b"), std::string("&b"));             // entity completes across feeds
    CHECK_EQ(d.feed("_x00"), std::string(""));              // nothing decodable yet
    CHECK_EQ(d.flush(), std::string("_x00"));               // incomplete escape stays literal at EOF

    ShellStderrDecoder d2;
    CHECK_EQ(d2.feed("text <S S=\"Err"), std::string("text "));       // marker split across feeds
    CHECK_EQ(d2.feed("or\">bad thing</S> tail"), std::string("bad thing\r\n tail"));

    ShellStderrDecoder d3;
    CHECK_EQ(d3.feed("<S S=\"Error\">unclosed"), std::string(""));    // record never closed
    CHECK_EQ(d3.flush(), std::string("unclosed"));                    // emitted as decoded text
}

static void test_keygc() {
    const std::set<std::string> trusted = {"QUJBTkQx", "QUJBTkQy"};

    // classify_keypair: KEEP iff the pub blob is in the state trust set.
    KeyPairInfo keep;
    keep.name = "k";
    keep.have_priv = true;
    keep.have_pub = true;
    keep.pub_blob = "QUJBTkQx";
    CHECK(classify_keypair(keep, trusted).verdict == KeyPairVerdict::Keep);

    KeyPairInfo untrusted;
    untrusted.have_priv = true;
    untrusted.have_pub = true;
    untrusted.pub_blob = "QU5PVEU=";
    auto vu = classify_keypair(untrusted, trusted);
    CHECK(vu.verdict == KeyPairVerdict::Delete);
    CHECK(vu.reason.find("not trusted") != std::string::npos);

    KeyPairInfo nopub;
    nopub.have_priv = true; // pub file missing entirely
    CHECK(classify_keypair(nopub, trusted).verdict == KeyPairVerdict::Delete);

    KeyPairInfo badpub;
    badpub.have_priv = true;
    badpub.have_pub = true; // pub present but unparseable -> pub_blob empty
    CHECK(classify_keypair(badpub, trusted).verdict == KeyPairVerdict::Delete);

    KeyPairInfo orphan;
    orphan.have_pub = true; // priv missing, blob untrusted
    orphan.pub_blob = "QU5PVEU=";
    CHECK(classify_keypair(orphan, trusted).verdict == KeyPairVerdict::Delete);

    KeyPairInfo trusted_no_priv;
    trusted_no_priv.have_pub = true; // priv missing but blob trusted -> KEEP
    trusted_no_priv.pub_blob = "QUJBTkQx";
    CHECK(classify_keypair(trusted_no_priv, trusted).verdict == KeyPairVerdict::Keep);

    // prune_authorized_keys: remove only untrusted ps-sshd@ lines.
    std::string text =
        "ssh-ed25519 QU1aV0VHQUJMT0JB yonneh0@github/1\n"
        "ssh-ed25519 QUJBTkQx ps-sshd@X1\n"
        "ssh-ed25519 QU5PVEU= ps-sspd@typo stays\n" // not a ps-sshd prefix: kept
        "ssh-ed25519 QU5PVEUz ps-sshd@X1\n" // untrusted ps-sshd: removed
        "ssh-ed25519 UkFEUkFUQk9C some-other-comment\n"
        "junk line with no shape\n"
        "\n";
    PruneResult pr = prune_authorized_keys(text, trusted);
    CHECK_EQ(pr.removed.size(), (size_t)1);
    CHECK(pr.removed[0].find("QU5PVEUz") != std::string::npos);
    CHECK(pr.kept_text.find("QU1aV0VHQUJMT0JB") != std::string::npos); // github line kept
    CHECK(pr.kept_text.find("QUJBTkQx") != std::string::npos); // trusted kept
    CHECK(pr.kept_text.find("QU5PVEU=") != std::string::npos); // non-ps-sshd comment kept
    CHECK(pr.kept_text.find("UkFEUkFUQk9C") != std::string::npos);
    CHECK(pr.kept_text.find("junk line") != std::string::npos);

    // A file with nothing to remove round-trips byte-for-byte (state hash stays
    // stable when keygc runs against the state authorized_keys).
    std::string noop = "ssh-ed25519 QUJBTkQx ps-sshd@X1\n";
    CHECK_EQ(prune_authorized_keys(noop, trusted).kept_text, noop);

    // CRLF is preserved on kept lines; removed lines lose their newline only.
    std::string crlf =
        "ssh-ed25519 QUJBTkQx ps-sshd@X1\r\nssh-ed25519 QU5PVEUz ps-sshd@X1\r\n";
    PruneResult pr2 = prune_authorized_keys(crlf, trusted);
    CHECK_EQ(pr2.removed.size(), (size_t)1);
    CHECK_EQ(pr2.kept_text, std::string("ssh-ed25519 QUJBTkQx ps-sshd@X1\r\n"));
}

static void test_sftp_paths() {
    // --- packet framing ---
    {
        FrameScan s = sftp_scan_frames(nullptr, 0);
        CHECK(!s.malformed);
        CHECK_EQ(s.packets, (size_t)0);
        CHECK_EQ(s.consumed, (size_t)0);
    }
    {
        const uint8_t one[] = {0x00, 0x00, 0x00, 0x02, 0x01, 0x02};
        FrameScan s = sftp_scan_frames(one, sizeof(one));
        CHECK(!s.malformed);
        CHECK_EQ(s.packets, (size_t)1);
        CHECK_EQ(s.consumed, (size_t)6);
    }
    {
        // two back-to-back packets: plen=2 (6 bytes) then plen=1 (5 bytes)
        const uint8_t two[] = {0x00, 0x00, 0x00, 0x02, 0x01, 0x02,
                               0x00, 0x00, 0x00, 0x01, 0x64};
        FrameScan s = sftp_scan_frames(two, sizeof(two));
        CHECK(!s.malformed);
        CHECK_EQ(s.packets, (size_t)2);
        CHECK_EQ(s.consumed, (size_t)11);
    }
    {
        // complete packet + incomplete tail (2 of 4 header bytes)
        const uint8_t partial[] = {0x00, 0x00, 0x00, 0x02, 0x01, 0x02,
                                   0x00, 0x00};
        FrameScan s = sftp_scan_frames(partial, sizeof(partial));
        CHECK(!s.malformed);
        CHECK_EQ(s.packets, (size_t)1);
        CHECK_EQ(s.consumed, (size_t)6);
    }
    {
        // header only, payload not yet arrived
        const uint8_t hdr[] = {0x00, 0x00, 0x00, 0x05};
        FrameScan s = sftp_scan_frames(hdr, sizeof(hdr));
        CHECK(!s.malformed);
        CHECK_EQ(s.packets, (size_t)0);
        CHECK_EQ(s.consumed, (size_t)0);
    }
    {
        const uint8_t zero[] = {0x00, 0x00, 0x00, 0x00, 0x01};
        FrameScan s = sftp_scan_frames(zero, sizeof(zero));
        CHECK(s.malformed);
    }
    {
        // length above SFTP_PACKET_SIZE_MAX (0x10000000)
        const uint8_t huge[] = {0x10, 0x00, 0x00, 0x01, 0x01};
        FrameScan s = sftp_scan_frames(huge, sizeof(huge));
        CHECK(s.malformed);
    }
    {
        // boundary: payload exactly fills the buffer
        const uint8_t exact[] = {0x00, 0x00, 0x00, 0x02, 0x01, 0x02};
        FrameScan s = sftp_scan_frames(exact, sizeof(exact));
        CHECK(!s.malformed);
        CHECK_EQ(s.packets, (size_t)1);
        CHECK_EQ(s.consumed, (size_t)6);
    }

    // --- path resolution ---
    const std::string home = "C:\\srv\\state";
    struct Case { const char* req; bool ok; const char* out; const char* err_sub; };
    const Case cases[] = {
        // home itself (RFC: realpath("") and realpath(".") are the home)
        {"",                    true,  "C:\\srv\\state",   nullptr},
        {".",                   true,  "C:\\srv\\state",   nullptr},
        {"..",                  true,  "C:\\srv",          nullptr},
        // absolute Windows paths (unchanged semantics)
        {"C:\\Users\\me",       true,  "C:\\Users\\me",    nullptr},
        {"C:/Users/me//x/../y", true,  "C:\\Users\\me\\y", nullptr},
        {"C:\\",                true,  "C:\\",             nullptr},
        {"c:\\foo",             true,  "C:\\foo",          nullptr},
        {"C:\\..\\..",          true,  "C:\\",             nullptr},
        {"C:\\a\\b\\..\\c",     true,  "C:\\a\\c",         nullptr},
        // rejections that stay rejections
        {"\\\\server\\share",   false, nullptr,            "UNC"},
        {"/foo",                false, nullptr,            "starting with '/'"},
        {"C:foo",               false, nullptr,            "drive-relative"},
        {"C:",                  false, nullptr,            "drive-relative"},
        // RELATIVE class (Task 8 defect D1): resolved against home.
        {"foo",                 true,  "C:\\srv\\state\\foo",   nullptr},
        {"foo/bar",             true,  "C:\\srv\\state\\foo\\bar", nullptr},
        {"foo\\\\bar",          true,  "C:\\srv\\state\\foo\\bar", nullptr},
        {"./foo",               true,  "C:\\srv\\state\\foo",   nullptr},
        {".\\foo",              true,  "C:\\srv\\state\\foo",   nullptr},
        {"./foo/./bar",         true,  "C:\\srv\\state\\foo\\bar", nullptr},
        {"foo/bar/../baz",      true,  "C:\\srv\\state\\foo\\baz", nullptr},
        {"../foo",              true,  "C:\\srv\\foo",     nullptr},
        {"..\\foo",             true,  "C:\\srv\\foo",     nullptr},
        {"../..",               true,  "C:\\",             nullptr},
        {"../../..",            true,  "C:\\",             nullptr}, // clamp at drive root
        {"../foo/../../bar",    true,  "C:\\bar",          nullptr},
        {"a/b/c/../../d",       true,  "C:\\srv\\state\\a\\d", nullptr},
        // a drive-rooted home joins without doubling separators
        {"D:\\x",                true,  "D:\\x",            nullptr},
    };
    for (const Case& tc : cases) {
        const ResolvedPath r = sftp_resolve_path(tc.req, home);
        CHECK_EQ(r.ok, tc.ok);
        if (tc.ok) {
            CHECK_EQ(r.path, std::string(tc.out));
        } else if (tc.err_sub) {
            CHECK(r.error.find(tc.err_sub) != std::string::npos);
        }
    }
    // ".." of a home with a trailing separator, and of a drive-root home
    {
        const ResolvedPath r = sftp_resolve_path("..", "C:\\srv\\state\\");
        CHECK(r.ok);
        CHECK_EQ(r.path, std::string("C:\\srv\\state"));
        const ResolvedPath r2 = sftp_resolve_path("..", "D:\\");
        CHECK(r2.ok);
        CHECK_EQ(r2.path, std::string("D:\\"));
        // relative class against the same trailing-separator home: one
        // separator between home and the request, never two.
        const ResolvedPath r3 = sftp_resolve_path("foo", "C:\\srv\\state\\");
        CHECK(r3.ok);
        CHECK_EQ(r3.path, std::string("C:\\srv\\state\\foo"));
        // relative class against a drive-root home
        const ResolvedPath r4 = sftp_resolve_path("foo", "D:\\");
        CHECK(r4.ok);
        CHECK_EQ(r4.path, std::string("D:\\foo"));
        const ResolvedPath r5 = sftp_resolve_path("..\\x", "D:\\");
        CHECK(r5.ok);
        CHECK_EQ(r5.path, std::string("D:\\x"));
    }
}

static void test_upgrade_helpers() {
    // poll_backoff_ms: 1-based attempt, doubling from base_ms, clamped to
    // cap_ms; pathological inputs clamp instead of overflowing.
    CHECK_EQ(poll_backoff_ms(1, 100, 2000), 100);
    CHECK_EQ(poll_backoff_ms(2, 100, 2000), 200);
    CHECK_EQ(poll_backoff_ms(3, 100, 2000), 400);
    CHECK_EQ(poll_backoff_ms(4, 100, 2000), 800);
    CHECK_EQ(poll_backoff_ms(5, 100, 2000), 1600);
    CHECK_EQ(poll_backoff_ms(6, 100, 2000), 2000);  // capped
    CHECK_EQ(poll_backoff_ms(99, 100, 2000), 2000); // capped
    CHECK_EQ(poll_backoff_ms(0, 100, 2000), 100);   // attempt clamped to 1
    CHECK_EQ(poll_backoff_ms(-3, 100, 500), 100);
    CHECK_EQ(poll_backoff_ms(2, 0, 2000), 2);       // base clamped to >= 1
    CHECK_EQ(poll_backoff_ms(1, 5000, 1000), 5000); // cap never below first step

    // task_gate_refusal: empty when the task exists, refusal text when absent.
    CHECK_EQ(task_gate_refusal(true, "upgrade", "run 'ps-sshd install' first"), std::string(""));
    CHECK_EQ(task_gate_refusal(false, "upgrade", "run 'ps-sshd install' first"),
             std::string("ps-sshd upgrade: scheduled task not registered; "
                         "run 'ps-sshd install' first"));
    CHECK_EQ(task_gate_refusal(false, "serve", "fix me"),
             std::string("ps-sshd serve: scheduled task not registered; fix me"));

    // sha256_file_hex: known digests, and empty for a missing file.
    const std::string tmp = "upgrade-helpers-tmp.bin";
    CHECK(write_file(tmp, std::string("abc")));
    CHECK_EQ(sha256_file_hex(tmp),
             std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    CHECK(write_file(tmp, std::string("")));
    CHECK_EQ(sha256_file_hex(tmp),
             std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    std::remove(tmp.c_str());
    CHECK_EQ(sha256_file_hex(tmp), std::string(""));
}

static void test_sftp_drive_shim() {
    // Windows OpenSSH client joins its cwd ("/") onto "C:/..." requests,
    // producing "/C:/..."; the resolver strips the leading slash only for
    // the drive pattern. Everything else keeps its old rejection behavior.
    const std::string home = "C:\\ProgramData\\ps-sshd";
    ResolvedPath r = sftp_resolve_path("/C:/Users/x", home);
    CHECK(r.ok);
    CHECK_EQ(r.path, std::string("C:\\Users\\x"));
    r = sftp_resolve_path("/c:/", home);
    CHECK(r.ok);
    CHECK_EQ(r.path, std::string("C:\\"));
    r = sftp_resolve_path("/C:/a/../b", home);
    CHECK(r.ok);
    CHECK_EQ(r.path, std::string("C:\\b"));
    // Drive pattern must be intact; these stay rejected.
    CHECK(!sftp_resolve_path("/C:foo", home).ok);    // drive-relative after strip
    CHECK(!sftp_resolve_path("/foo", home).ok);      // relative, drive-less
    CHECK(!sftp_resolve_path("//C:/x", home).ok);    // not the drive pattern
    CHECK(!sftp_resolve_path("//server/share", home).ok); // slash-form UNC
    // Shims do not disturb plain behavior.
    CHECK_EQ(sftp_resolve_path(".", home).path, home);
    CHECK_EQ(sftp_resolve_path("C:/Windows", home).path,
             std::string("C:\\Windows"));
}

static void test_sftp_ops() {
    // ---- error map: Win32 code -> SSH_FX (table documented in sftp_ops.h) ----
    CHECK_EQ(sftp_fx_from_win32_error(2), (uint32_t)SSH_FX_NO_SUCH_FILE);
    CHECK_EQ(sftp_fx_from_win32_error(3), (uint32_t)SSH_FX_NO_SUCH_FILE);
    CHECK_EQ(sftp_fx_from_win32_error(5), (uint32_t)SSH_FX_PERMISSION_DENIED);
    CHECK_EQ(sftp_fx_from_win32_error(123), (uint32_t)SSH_FX_BAD_MESSAGE);
    CHECK_EQ(sftp_fx_from_win32_error(206), (uint32_t)SSH_FX_BAD_MESSAGE);
    CHECK_EQ(sftp_fx_from_win32_error(32), (uint32_t)SSH_FX_FAILURE);  // sharing violation
    CHECK_EQ(sftp_fx_from_win32_error(0), (uint32_t)SSH_FX_FAILURE);   // unmapped -> default

    // ---- audit err strings (Task 8 defect D1: failed ops used to log
    //      err="", hiding the reason) ----
    CHECK_EQ(sftp_fx_name(SSH_FX_OK), std::string("ok"));
    CHECK_EQ(sftp_fx_name(SSH_FX_EOF), std::string("end of file"));
    CHECK_EQ(sftp_fx_name(SSH_FX_NO_SUCH_FILE), std::string("no such file"));
    CHECK_EQ(sftp_fx_name(SSH_FX_PERMISSION_DENIED), std::string("permission denied"));
    CHECK_EQ(sftp_fx_name(SSH_FX_FAILURE), std::string("failure"));
    CHECK_EQ(sftp_fx_name(SSH_FX_BAD_MESSAGE), std::string("bad message"));
    CHECK_EQ(sftp_fx_name(SSH_FX_INVALID_HANDLE), std::string("invalid handle"));
    CHECK_EQ(sftp_fx_name(SSH_FX_FILE_ALREADY_EXISTS), std::string("file already exists"));
    CHECK_EQ(sftp_fx_name(99), std::string("unknown status (99)"));
    // Composition precedence: explicit detail > win32 message > fx name.
    CHECK_EQ(sftp_audit_err_detail(SSH_FX_FAILURE, 0, "drive-relative paths are not allowed"),
             std::string("drive-relative paths are not allowed"));
    CHECK_EQ(sftp_audit_err_detail(SSH_FX_FAILURE, 0, ""), std::string("failure"));
    CHECK_EQ(sftp_audit_err_detail(SSH_FX_NO_SUCH_FILE, 0, ""), std::string("no such file"));
    // OK and EOF are normal conditions: no error text (EOF ends a listing).
    CHECK_EQ(sftp_audit_err_detail(SSH_FX_OK, 0, ""), std::string(""));
    CHECK_EQ(sftp_audit_err_detail(SSH_FX_EOF, 0, ""), std::string(""));
    // Win32 branch: non-empty and always carries the numeric code.
    {
        const std::string e = sftp_audit_err_detail(SSH_FX_NO_SUCH_FILE, 2, "");
        CHECK(!e.empty());
        CHECK(e.find("win32 2") != std::string::npos);
        const std::string e5 = sftp_audit_err_detail(SSH_FX_PERMISSION_DENIED, 5, "");
        CHECK(e5.find("win32 5") != std::string::npos);
    }

    // ---- attribute bits: SIZE|PERMISSIONS|ACCMODTIME, never UIDGID ----
    CHECK_EQ(sftp_attr_flags(), (uint32_t)(0x1u | 0x4u | 0x8u));

    // ---- permissions/type synthesis (type bits per vendored SSH_S_IF*) ----
    FileEntryInfo dir_info;
    dir_info.is_directory = true;
    CHECK_EQ(sftp_permissions_for(dir_info), (uint32_t)0040755);
    CHECK_EQ((int)sftp_type_for(dir_info), (int)SSH_FILEXFER_TYPE_DIRECTORY);
    FileEntryInfo file_info;
    CHECK_EQ(sftp_permissions_for(file_info), (uint32_t)0100644);
    CHECK_EQ((int)sftp_type_for(file_info), (int)SSH_FILEXFER_TYPE_REGULAR);
    FileEntryInfo ro_file;
    ro_file.read_only = true;
    CHECK_EQ(sftp_permissions_for(ro_file), (uint32_t)0100444);
    FileEntryInfo ro_dir;
    ro_dir.is_directory = true;
    ro_dir.read_only = true;
    CHECK_EQ(sftp_permissions_for(ro_dir), (uint32_t)0040555);
    FileEntryInfo reparse;
    reparse.is_reparse_point = true;
    CHECK_EQ(sftp_permissions_for(reparse), (uint32_t)0120777);
    CHECK_EQ((int)sftp_type_for(reparse), (int)SSH_FILEXFER_TYPE_SYMLINK);

    // ---- FILETIME -> Unix seconds ----
    constexpr uint64_t kEpoch1970Filetime = 116444736000000000ULL;
    CHECK_EQ(sftp_filetime_to_epoch(0), (uint64_t)0);
    CHECK_EQ(sftp_filetime_to_epoch(kEpoch1970Filetime - 1), (uint64_t)0);
    CHECK_EQ(sftp_filetime_to_epoch(kEpoch1970Filetime), (uint64_t)0);
    CHECK_EQ(sftp_filetime_to_epoch(kEpoch1970Filetime + 10 * 10000000ULL), (uint64_t)10);
    CHECK_EQ(sftp_filetime_to_epoch(kEpoch1970Filetime + 19999999ULL), (uint64_t)1);

    // ---- ctime-style mtime + long-name shape (fixed local-time instants) ----
    std::tm fields{};
    fields.tm_year = 126;  // 2026
    fields.tm_mon = 11;    // December
    fields.tm_mday = 10;
    fields.tm_hour = 6;
    fields.tm_min = 12;
    fields.tm_sec = 8;
    const time_t instant = mktime(&fields);
    CHECK(instant != static_cast<time_t>(-1));
    const uint64_t filetime =
        (static_cast<uint64_t>(instant) + 11644473600ULL) * 10000000ULL;
    CHECK_EQ(sftp_format_mtime(sftp_filetime_to_epoch(filetime)),
             std::string("Dec 10 06:12:08 2026"));
    fields.tm_mday = 5;  // single-digit day: space-padded to two columns
    const time_t instant2 = mktime(&fields);
    CHECK(instant2 != static_cast<time_t>(-1));
    const uint64_t filetime2 =
        (static_cast<uint64_t>(instant2) + 11644473600ULL) * 10000000ULL;
    CHECK_EQ(sftp_format_mtime(sftp_filetime_to_epoch(filetime2)),
             std::string("Dec  5 06:12:08 2026"));

    FileEntryInfo fe;
    fe.size = 1234;
    fe.last_write_filetime = filetime;
    CHECK_EQ(sftp_long_name("t.txt", fe),
             std::string("-rw-r--r--   1 0 0 1234 Dec 10 06:12:08 2026 t.txt"));
    FileEntryInfo fe_dir;
    fe_dir.is_directory = true;
    fe_dir.last_write_filetime = filetime2;
    CHECK_EQ(sftp_long_name("d", fe_dir),
             std::string("drwxr-xr-x   1 0 0 0 Dec  5 06:12:08 2026 d"));
    FileEntryInfo fe_link;
    fe_link.is_reparse_point = true;
    fe_link.last_write_filetime = filetime;
    CHECK_EQ(sftp_long_name("l", fe_link),
             std::string("lrwxrwxrwx   1 0 0 0 Dec 10 06:12:08 2026 l"));
    // Vendor bound: MAX_LONG_NAME_LEN (350) truncation.
    CHECK_EQ(sftp_long_name(std::string(400, 'x'), fe).size(), (size_t)350);

    // ---- audit path truncation ----
    CHECK_EQ(sftp_truncate_for_audit(std::string(180, 'a')), std::string(180, 'a'));
    const std::string over = sftp_truncate_for_audit(std::string(181, 'a'));
    CHECK_EQ(over.size(), (size_t)180 + 14);  // "...[truncated]" suffix
    CHECK(over.compare(0, 180, std::string(180, 'a')) == 0);

    // ---- entry-info extraction from raw WIN32_FIND_DATAW-shaped fields ----
    const FileEntryInfo extracted =
        sftp_entry_info_from_win32(0x10u /*DIRECTORY*/, 0xBBu, 0xAAu,
                                   0x22u, 0x11u, 0x44u, 0x33u);
    CHECK(extracted.is_directory);
    CHECK(!extracted.is_reparse_point);
    CHECK(!extracted.read_only);
    CHECK_EQ(extracted.size, ((uint64_t)0xBBu << 32) | 0xAAu);
    CHECK_EQ(extracted.last_write_filetime, ((uint64_t)0x22u << 32) | 0x11u);
    CHECK_EQ(extracted.last_access_filetime, ((uint64_t)0x44u << 32) | 0x33u);

    // ---- DirEnumerator smoke: real temp dir, non-ASCII name, EOF behavior ----
    std::wstring unicode_file_path;
    std::filesystem::path enum_dir;
    {
        const std::wstring unique =
            L"ps-sshd-enum-" +
            std::to_wstring(static_cast<unsigned long long>(
                std::chrono::steady_clock::now().time_since_epoch().count()));
        enum_dir = std::filesystem::temp_directory_path() / unique;
        std::filesystem::create_directory(enum_dir);
        // "тест-ünïcode-☃.txt" as explicit UTF-8 bytes (source stays ASCII).
        const std::string unicode_name =
            "\xd1\x82\xd0\xb5\xd1\x81\xd1\x82-\xc3\xbcn\xc3\xaf"
            "code-\xe2\x98\x83.txt";
        unicode_file_path =
            enum_dir.wstring() + L"\\" + utf8_to_wide(unicode_name);
        HANDLE f1 = CreateFileW(unicode_file_path.c_str(), GENERIC_WRITE, 0,
                                nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                                nullptr);
        CHECK(f1 != INVALID_HANDLE_VALUE);
        if (f1 != INVALID_HANDLE_VALUE) {
            const char payload = 'x';
            DWORD written = 0;
            WriteFile(f1, &payload, 1, &written, nullptr);
            CloseHandle(f1);
        }
        const std::wstring alpha_path = enum_dir.wstring() + L"\\alpha.txt";
        HANDLE f2 = CreateFileW(alpha_path.c_str(), GENERIC_WRITE, 0, nullptr,
                                CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        CHECK(f2 != INVALID_HANDLE_VALUE);
        if (f2 != INVALID_HANDLE_VALUE) CloseHandle(f2);

        DirEnumerator enumerator(enum_dir.wstring());
        CHECK(!enumerator.open_failed());
        CHECK_EQ(enumerator.open_error(), (uint32_t)0);

        std::vector<SftpDirEntry> batch;
        CHECK(enumerator.next_batch(batch, DirEnumerator::kReaddirBatch));
        CHECK_EQ(batch.size(), (size_t)2);  // "."/".." must be filtered out
        bool saw_unicode = false;
        bool saw_alpha = false;
        for (const SftpDirEntry& entry : batch) {
            if (entry.name == unicode_name) {
                saw_unicode = true;
                CHECK_EQ(entry.info.size, (uint64_t)1);
            }
            if (entry.name == "alpha.txt") saw_alpha = true;
        }
        CHECK(saw_unicode);  // UTF-8 round-trip through FindFirstFileW/FindNextFileW
        CHECK(saw_alpha);
        // NOTE: exhaustion may already be known here (the batch consumed the
        // directory and observed ERROR_NO_MORE_FILES in the same pass) — that
        // is correct behavior; the tail checks below pin the EOF semantics.

        std::vector<SftpDirEntry> tail;
        CHECK(enumerator.next_batch(tail, DirEnumerator::kReaddirBatch));
        CHECK_EQ(tail.size(), (size_t)0);
        CHECK(enumerator.exhausted());

        // EOF is sticky and idempotent.
        std::vector<SftpDirEntry> again;
        CHECK(enumerator.next_batch(again, DirEnumerator::kReaddirBatch));
        CHECK_EQ(again.size(), (size_t)0);
        CHECK(enumerator.exhausted());

        // Missing directory -> open_failed with ERROR_PATH_NOT_FOUND (3).
        DirEnumerator missing(enum_dir.wstring() + L"\\no-such-dir");
        CHECK(missing.open_failed());
        CHECK_EQ(missing.open_error(), (uint32_t)3);
    }  // enumerator destructors run here (FindClose)

    std::error_code ec;
    std::filesystem::remove(std::filesystem::path(unicode_file_path), ec);
    std::filesystem::remove(enum_dir / "alpha.txt", ec);
    std::filesystem::remove(enum_dir, ec);
}

// Task 7 S7.2: OPEN flag translation table. Vendor ladder: buildtree
// sftpserver.c:1135-1161 (READ/WRITE bits, APPEND/CREAT/TRUNC inside the
// WRITE branch, "Flag error" FAILURE otherwise); SSH_FXF values: installed
// sftp.h:1429-1435.
static void test_sftp_open_plan() {
    // Neither access bit -> vendor "Flag error" FAILURE (:1157-1160).
    {
        const SftpOpenPlan p = sftp_open_plan(0);
        CHECK(!p.ok);
        CHECK(p.fx == SSH_FX_FAILURE);
        CHECK(std::string(p.message) == "Flag error");
    }
    // READ only.
    {
        const SftpOpenPlan p = sftp_open_plan(SSH_FXF_READ);
        CHECK(p.ok);
        CHECK(p.access == static_cast<uint32_t>(GENERIC_READ));
        CHECK(p.creation == static_cast<uint32_t>(OPEN_EXISTING));
        CHECK(!p.append);
    }
    // WRITE only.
    {
        const SftpOpenPlan p = sftp_open_plan(SSH_FXF_WRITE);
        CHECK(p.ok);
        CHECK(p.access == static_cast<uint32_t>(GENERIC_WRITE));
        CHECK(p.creation == static_cast<uint32_t>(OPEN_EXISTING));
        CHECK(!p.append);
    }
    // READ|WRITE.
    {
        const SftpOpenPlan p = sftp_open_plan(SSH_FXF_READ | SSH_FXF_WRITE);
        CHECK(p.ok);
        CHECK(p.access ==
              static_cast<uint32_t>(GENERIC_READ | GENERIC_WRITE));
        CHECK(p.creation == static_cast<uint32_t>(OPEN_EXISTING));
    }
    // WRITE|CREAT -> OPEN_ALWAYS.
    {
        const SftpOpenPlan p =
            sftp_open_plan(SSH_FXF_WRITE | SSH_FXF_CREAT);
        CHECK(p.ok);
        CHECK(p.creation == static_cast<uint32_t>(OPEN_ALWAYS));
    }
    // WRITE|CREAT|TRUNC -> CREATE_ALWAYS.
    {
        const SftpOpenPlan p =
            sftp_open_plan(SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC);
        CHECK(p.ok);
        CHECK(p.creation == static_cast<uint32_t>(CREATE_ALWAYS));
    }
    // WRITE|CREAT|EXCL -> CREATE_NEW (vendor ignores EXCL; we honour it).
    {
        const SftpOpenPlan p =
            sftp_open_plan(SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_EXCL);
        CHECK(p.ok);
        CHECK(p.creation == static_cast<uint32_t>(CREATE_NEW));
    }
    // EXCL wins over TRUNC: CREATE_NEW never truncates.
    {
        const SftpOpenPlan p = sftp_open_plan(SSH_FXF_WRITE | SSH_FXF_CREAT |
                                              SSH_FXF_EXCL | SSH_FXF_TRUNC);
        CHECK(p.ok);
        CHECK(p.creation == static_cast<uint32_t>(CREATE_NEW));
    }
    // WRITE|TRUNC without CREAT -> TRUNCATE_EXISTING (fails at runtime with
    // ACCESS_DENIED on a read-only handle — the PERMISSION_DENIED path).
    {
        const SftpOpenPlan p =
            sftp_open_plan(SSH_FXF_WRITE | SSH_FXF_TRUNC);
        CHECK(p.ok);
        CHECK(p.creation == static_cast<uint32_t>(TRUNCATE_EXISTING));
    }
    // READ|TRUNC (no WRITE): the vendor's O_RDONLY branch ignores TRUNC
    // (:1155-1156); so do we — ACCESS_DENIED would be the wrong signal for
    // a legal read.
    {
        const SftpOpenPlan p =
            sftp_open_plan(SSH_FXF_READ | SSH_FXF_TRUNC);
        CHECK(p.ok);
        CHECK(p.access == static_cast<uint32_t>(GENERIC_READ));
        CHECK(p.creation == static_cast<uint32_t>(OPEN_EXISTING));
        CHECK(!p.append);
    }
    // WRITE|APPEND -> GENERIC_WRITE|FILE_APPEND_DATA + append flag.
    {
        const SftpOpenPlan p =
            sftp_open_plan(SSH_FXF_WRITE | SSH_FXF_APPEND);
        CHECK(p.ok);
        CHECK(p.access ==
              static_cast<uint32_t>(GENERIC_WRITE | FILE_APPEND_DATA));
        CHECK(p.append);
    }
    // READ|WRITE|APPEND.
    {
        const SftpOpenPlan p =
            sftp_open_plan(SSH_FXF_READ | SSH_FXF_WRITE | SSH_FXF_APPEND);
        CHECK(p.ok);
        CHECK(p.access == static_cast<uint32_t>(GENERIC_READ |
                                                GENERIC_WRITE |
                                                FILE_APPEND_DATA));
        CHECK(p.append);
    }
    // APPEND without WRITE: the vendor's read branch ignores APPEND
    // (:1155-1156), so do we.
    {
        const SftpOpenPlan p =
            sftp_open_plan(SSH_FXF_READ | SSH_FXF_APPEND);
        CHECK(p.ok);
        CHECK(p.access == static_cast<uint32_t>(GENERIC_READ));
        CHECK(!p.append);
    }
    // TEXT is accepted and ignored (installed sftp.h:1435; no Win32 text
    // mode). READ|TEXT behaves exactly like READ.
    {
        const SftpOpenPlan p =
            sftp_open_plan(SSH_FXF_READ | SSH_FXF_TEXT);
        CHECK(p.ok);
        CHECK(p.access == static_cast<uint32_t>(GENERIC_READ));
        CHECK(p.creation == static_cast<uint32_t>(OPEN_EXISTING));
    }
    // TEXT alone still fails the access-bit ladder.
    {
        const SftpOpenPlan p = sftp_open_plan(SSH_FXF_TEXT);
        CHECK(!p.ok);
        CHECK(p.fx == SSH_FX_FAILURE);
    }
    // Unknown high bits are ignored (the vendor tests known bits only).
    {
        const SftpOpenPlan p =
            sftp_open_plan(SSH_FXF_READ | 0x80000000u);
        CHECK(p.ok);
        CHECK(p.access == static_cast<uint32_t>(GENERIC_READ));
    }
    // Server read cap: documented value (sftp_ops.h rationale).
    CHECK(kSftpReadCap == 65536);
    // Tagged-table idle state: a default DirEnumerator is inert and closes
    // cleanly (Task 7 SftpHandle carries one for kFile handles).
    {
        DirEnumerator d;
        CHECK(!d.open_failed());
        d.close();
        d.close();
    }
}

// Task 8 S8.1: the error-table extensions and the SETSTAT mode->READONLY
// mapping (lead ruling: any owner/group/other write bit clears
// FILE_ATTRIBUTE_READONLY; no write bits at all sets it).
static void test_sftp_name_ops_policy() {
    // --- error table ---
    CHECK(sftp_fx_from_win32_error(80) == SSH_FX_FILE_ALREADY_EXISTS);   // FILE_EXISTS
    CHECK(sftp_fx_from_win32_error(183) == SSH_FX_FILE_ALREADY_EXISTS);  // ALREADY_EXISTS
    // DIR_NOT_EMPTY: libssh 0.11 has no dedicated code; the vendor's default
    // arm (ENOTEMPTY -> SSH_FX_FAILURE, sftpserver.c:1012) stands.
    CHECK(sftp_fx_from_win32_error(145) == SSH_FX_FAILURE);
    // Pre-existing rows unchanged:
    CHECK(sftp_fx_from_win32_error(2) == SSH_FX_NO_SUCH_FILE);
    CHECK(sftp_fx_from_win32_error(3) == SSH_FX_NO_SUCH_FILE);
    CHECK(sftp_fx_from_win32_error(5) == SSH_FX_PERMISSION_DENIED);
    CHECK(sftp_fx_from_win32_error(123) == SSH_FX_BAD_MESSAGE);
    CHECK(sftp_fx_from_win32_error(206) == SSH_FX_BAD_MESSAGE);
    CHECK(sftp_fx_from_win32_error(17) == SSH_FX_FAILURE);   // NOT_SAME_DEVICE
    CHECK(sftp_fx_from_win32_error(32) == SSH_FX_FAILURE);   // SHARING_VIOLATION
    CHECK(sftp_fx_from_win32_error(0) == SSH_FX_FAILURE);    // default arm
    // --- mode -> readonly ---
    CHECK(sftp_mode_wants_readonly(0444u));
    CHECK(sftp_mode_wants_readonly(0555u));
    CHECK(sftp_mode_wants_readonly(0400u));
    CHECK(sftp_mode_wants_readonly(0000u));
    CHECK(sftp_mode_wants_readonly(0111u));  // execute-only still read-only
    CHECK(!sftp_mode_wants_readonly(0644u));
    CHECK(!sftp_mode_wants_readonly(0755u));
    CHECK(!sftp_mode_wants_readonly(0600u));
    CHECK(!sftp_mode_wants_readonly(0222u));
    CHECK(!sftp_mode_wants_readonly(0200u));  // owner write alone suffices
    CHECK(!sftp_mode_wants_readonly(0020u));  // group write alone suffices
    CHECK(!sftp_mode_wants_readonly(0002u));  // other write alone suffices
    // --- attribute flip preserves every other bit ---
    CHECK(sftp_apply_readonly(FILE_ATTRIBUTE_NORMAL, true) ==
          (FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_READONLY));
    CHECK(sftp_apply_readonly(FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_HIDDEN |
                                  FILE_ATTRIBUTE_SYSTEM,
                              true) ==
          (FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_HIDDEN |
               FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_READONLY));
    CHECK(sftp_apply_readonly(FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_READONLY,
                              false) == FILE_ATTRIBUTE_NORMAL);
    CHECK(sftp_apply_readonly(FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_HIDDEN |
                                  FILE_ATTRIBUTE_SYSTEM |
                                  FILE_ATTRIBUTE_READONLY,
                              false) ==
          (FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_HIDDEN |
               FILE_ATTRIBUTE_SYSTEM));
    // Idempotence both ways.
    CHECK(sftp_apply_readonly(FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_READONLY,
                              true) ==
          (FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_READONLY));
    CHECK(sftp_apply_readonly(FILE_ATTRIBUTE_NORMAL, false) ==
          FILE_ATTRIBUTE_NORMAL);
}

// ---- Task 10 (audit cycle 1 ruled fixes) ------------------------------------

// S10 (strict CLI numerics) + S8 (absolute --state-dir) + the pure helpers.
static void test_strict_cli() {
    unsigned long long v = 123;
    CHECK(parse_uint_strict("0", v) && v == 0);
    CHECK(parse_uint_strict("22", v) && v == 22);
    CHECK(parse_uint_strict("65535", v) && v == 65535);
    CHECK(parse_uint_strict("18446744073709551615", v) && v == 18446744073709551615ULL);
    CHECK(!parse_uint_strict("", v));
    CHECK(!parse_uint_strict(" 22", v)); // leading space
    CHECK(!parse_uint_strict("22 ", v)); // trailing space
    CHECK(!parse_uint_strict("+22", v)); // sign
    CHECK(!parse_uint_strict("-22", v));
    CHECK(!parse_uint_strict("2a2", v)); // embedded junk
    CHECK(!parse_uint_strict("1e3", v));
    CHECK(!parse_uint_strict("0x10", v));
    CHECK(!parse_uint_strict("22abc", v)); // the atoi-era coercion
    CHECK(!parse_uint_strict("18446744073709551616", v)); // u64 overflow
    CHECK(!parse_uint_strict("99999999999999999999999", v));

    CHECK(is_absolute_path("C:\\ProgramData\\ps-sshd"));
    CHECK(is_absolute_path("C:/ProgramData/ps-sshd"));
    CHECK(is_absolute_path("C:\\"));
    CHECK(is_absolute_path("\\\\server\\share\\ps-sshd"));
    CHECK(is_absolute_path("\\??\\C:\\ps-sshd"));
    CHECK(!is_absolute_path(""));
    CHECK(!is_absolute_path("ps-sshd"));    // relative
    CHECK(!is_absolute_path(".\\ps-sshd"));
    CHECK(!is_absolute_path("..\\ps-sshd"));
    CHECK(!is_absolute_path("C:ps-sshd"));  // drive-relative
    CHECK(!is_absolute_path("\\ps-sshd"));  // drive-rooted, not absolute
    CHECK(!is_absolute_path("/ps-sshd"));   // POSIX-looking

    // parse_config now rejects what atoi once accepted.
    {
        const char* argv[] = {"ps-sshd", "serve", "--port", "22a"};
        CHECK(!parse_config(4, const_cast<char**>(argv)).error.empty());
    }
    {
        const char* argv[] = {"ps-sshd", "serve", "--port", " 22"};
        CHECK(!parse_config(4, const_cast<char**>(argv)).error.empty());
    }
    {
        const char* argv[] = {"ps-sshd", "serve", "--port", "+22"};
        CHECK(!parse_config(4, const_cast<char**>(argv)).error.empty());
    }
    {
        const char* argv[] = {"ps-sshd", "serve", "--port", "70000"};
        CHECK(!parse_config(4, const_cast<char**>(argv)).error.empty());
    }
    {
        const char* argv[] = {"ps-sshd", "serve", "--port", "0"};
        CHECK(!parse_config(4, const_cast<char**>(argv)).error.empty());
    }
    {
        const char* argv[] = {"ps-sshd", "serve", "--timeout-ms", "1e3"};
        CHECK(!parse_config(4, const_cast<char**>(argv)).error.empty());
    }
    {
        const char* argv[] = {"ps-sshd", "serve", "--timeout-ms", "999"};
        CHECK(!parse_config(4, const_cast<char**>(argv)).error.empty()); // floor
    }
    {
        const char* argv[] = {"ps-sshd", "serve", "--timeout-ms", "86400001"};
        CHECK(!parse_config(4, const_cast<char**>(argv)).error.empty()); // 24 h ceiling
    }
    {
        const char* argv[] = {"ps-sshd", "serve", "--timeout-ms", "30000"};
        Config cfg = parse_config(4, const_cast<char**>(argv));
        CHECK(cfg.error.empty());
        CHECK_EQ(cfg.exec_timeout_ms, 30000LL);
    }
    // S8: relative --state-dir refused at parse time (no FS side effects);
    // absolute accepted (resolve_config would create it — not called here).
    {
        const char* rel[] = {"ps-sshd", "serve", "--state-dir", "relative\\dir"};
        CHECK(!parse_config(4, const_cast<char**>(rel)).error.empty());
    }
    {
        const char* dr[] = {"ps-sshd", "serve", "--state-dir", "C:foo"};
        CHECK(!parse_config(4, const_cast<char**>(dr)).error.empty());
    }
    {
        const char* abs[] = {"ps-sshd", "serve", "--state-dir", "C:\\ProgramData\\ps-sshd-t10"};
        CHECK(parse_config(4, const_cast<char**>(abs)).error.empty());
    }
    {
        const char* unc[] = {"ps-sshd", "serve", "--state-dir", "\\\\server\\share\\ps-sshd"};
        CHECK(parse_config(4, const_cast<char**>(unc)).error.empty());
    }
}

// S7/F4: charset-conversion guards on pathological input.
static void test_charset_guards() {
    // Length-explicit round trip: an embedded NUL survives as U+0000.
    // (Explicit length: a "a\0b" literal would truncate at construction.)
    {
        std::wstring w = utf8_to_wide(std::string("a\0b", 3));
        CHECK_EQ(w.size(), 3u);
        CHECK_EQ(static_cast<int>(w[1]), 0);
        CHECK_EQ(wide_to_utf8(w), std::string("a\0b", 3));
    }
    // Truncated 3-byte sequence: invalid UTF-8. Invariant: refusal (empty)
    // or substitution (U+FFFD) — never a crash, never a NUL.
    {
        std::wstring w = utf8_to_wide(std::string("x\xE4\xB8"));
        CHECK(w.empty() || w.find(L'\0') == std::wstring::npos);
        CHECK(w.empty() || w.find(L'\uFFFD') != std::wstring::npos);
    }
    // Overlong NUL (C0 80): must never materialize as a real NUL code point.
    {
        std::wstring ol = utf8_to_wide(std::string("\xC0\xAF"));
        CHECK(ol.empty() || ol.find(L'\0') == std::wstring::npos);
        CHECK(ol.empty() || ol.find(L'\uFFFD') != std::wstring::npos);
    }
    // Lone high surrogate: refusal or best-fit — never uncontrolled garbage.
    {
        std::wstring lone(1, 0xD800);
        std::string s = wide_to_utf8(lone);
        CHECK(s.empty() || s == "?" || s == "\xEF\xBF\xBD");
    }
    // Multibyte round trip (explicit bytes: MSVC would re-encode narrow
    // literals for the ANSI code page).
    {
        std::string in = std::string("e") + "\xC3\xA9\xE4\xB8\x96"; // e + é + 世
        std::wstring w = utf8_to_wide(in);
        CHECK_EQ(w.size(), 3u);
        CHECK_EQ(wide_to_utf8(w), in);
    }
}

// S3/F3: the per-stream 16 MiB exec cap. Two heavy runs (~17 MiB each);
// the cap must fire, mark in-stream, count dropped bytes, and leave the
// exit code untouched.
static void test_exec_output_cap() {
    {
        ExecResult r =
            run_powershell_exec("[Console]::Out.Write('x' * (17 * 1024 * 1024))", 120000, nullptr);
        CHECK(r.started);
        CHECK(!r.timed_out);
        CHECK(!r.aborted);
        CHECK_EQ(r.exit_code, 0); // truncation never changes the real status
        CHECK(r.stdout_truncated);
        CHECK(!r.stderr_truncated);
        CHECK(r.stdout_dropped_bytes > 0);
        CHECK_EQ(r.stderr_dropped_bytes, 0ull);
        // captured text = cap + marker, nothing beyond
        CHECK(r.stdout_text.size() <= kExecStreamCapBytes + 256);
        CHECK(r.stdout_text.find("output truncated at 16777216") != std::string::npos);
        CHECK(r.stdout_text.find('x') != std::string::npos);
    }
    {
        ExecResult r =
            run_powershell_exec("[Console]::Error.Write('y' * (17 * 1024 * 1024))", 120000, nullptr);
        CHECK(r.started);
        CHECK_EQ(r.exit_code, 0);
        CHECK(r.stderr_truncated);
        CHECK(!r.stdout_truncated);
        CHECK(r.stderr_dropped_bytes > 0);
        CHECK(r.stderr_text.size() <= kExecStreamCapBytes + 256);
        CHECK(r.stderr_text.find("output truncated at 16777216") != std::string::npos);
    }
}

// F10: PS escapes non-BMP code points as a UTF-16 surrogate pair; the demangler
// must join them into one 4-byte UTF-8 sequence (was: dropped entirely).
static void test_clixml_surrogates() {
    // Real PS 5.1 form (verified via Export-Clixml): each escape carries its
    // own trailing underscore — "<S>_xD83D__xDE00_</S>" for U+1F600.
    CHECK_EQ(demangle_clixml("_xD83D__xDE00_"), std::string("\xF0\x9F\x98\x80", 4));
    // Same pair embedded in text.
    CHECK_EQ(demangle_clixml("a_xD83D__xDE00_b"), std::string("a\xF0\x9F\x98\x80" "b", 6));
    // Unpaired high surrogate: dropped (no faithful single character).
    CHECK_EQ(demangle_clixml("_xD83D_"), std::string(""));
    // Lone low surrogate: dropped.
    CHECK_EQ(demangle_clixml("_xDC00_"), std::string(""));
    // High followed by a non-surrogate escape: pair not formed, high dropped,
    // the following escape still decodes.
    CHECK_EQ(demangle_clixml("_xD83D__x0041_"), std::string("A"));
    // BMP passthrough unchanged.
    CHECK_EQ(demangle_clixml("_x00e9_"), std::string("\xC3\xA9"));
}

// Cycle-2 F-T12-2: truncation is audited as one line per truncated stream —
// never a merged "stdout+stderr" line (lead ruling: machine-readable precision
// beats compactness). The emission logic is pure, so single/dual cases are
// unit-testable without a server.
static void test_truncation_audit_lines() {
    auto field = [](const AuditFields& f, const std::string& k) -> std::string {
        for (const auto& kv : f)
            if (kv.first == k) return kv.second;
        return std::string("<missing>");
    };
    // Neither stream truncated -> no lines at all.
    CHECK_EQ(exec_truncation_audit_lines(false, 0, false, 0, 100).size(), (size_t)0);
    // stdout only -> exactly one line carrying stdout's own dropped count.
    {
        auto lines = exec_truncation_audit_lines(true, 5, false, 0, 100);
        CHECK_EQ(lines.size(), (size_t)1);
        if (lines.size() == 1) {
            CHECK_EQ(field(lines[0], "stream"), std::string("stdout"));
            CHECK_EQ(field(lines[0], "dropped_bytes"), std::string("5"));
            CHECK_EQ(field(lines[0], "cap_bytes"), std::string("100"));
        }
    }
    // stderr only -> exactly one line, stderr's stream name.
    {
        auto lines = exec_truncation_audit_lines(false, 0, true, 7, 100);
        CHECK_EQ(lines.size(), (size_t)1);
        if (lines.size() == 1) {
            CHECK_EQ(field(lines[0], "stream"), std::string("stderr"));
            CHECK_EQ(field(lines[0], "dropped_bytes"), std::string("7"));
        }
    }
    // Both streams -> two lines, each with its OWN stream and dropped count
    // (never merged, never summed).
    {
        auto lines = exec_truncation_audit_lines(true, 5, true, 12, 100);
        CHECK_EQ(lines.size(), (size_t)2);
        if (lines.size() == 2) {
            CHECK_EQ(field(lines[0], "stream"), std::string("stdout"));
            CHECK_EQ(field(lines[0], "dropped_bytes"), std::string("5"));
            CHECK_EQ(field(lines[1], "stream"), std::string("stderr"));
            CHECK_EQ(field(lines[1], "dropped_bytes"), std::string("12"));
        }
    }
    // The flag, not the count, decides emission: truncated with 0 dropped
    // still gets its line.
    {
        auto lines = exec_truncation_audit_lines(true, 0, false, 0, 100);
        CHECK_EQ(lines.size(), (size_t)1);
        if (lines.size() == 1) CHECK_EQ(field(lines[0], "dropped_bytes"), std::string("0"));
    }
}

int main() {
    test_base64();
    test_encoded_command();
    test_ssh_wire();
    test_authz_parse();
    test_config();
    test_audit_line();
    test_truncation_audit_lines();
    test_key_material();
    test_translate_shell_line();
    test_stderr_decoder();
    test_keygc();
    test_sftp_paths();
    test_sftp_drive_shim();
    test_upgrade_helpers();
    test_sftp_ops();
    test_sftp_open_plan();
    test_sftp_name_ops_policy();
    test_strict_cli();
    test_charset_guards();
    test_exec_output_cap();
    test_clixml_surrogates();
    std::printf("%d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}