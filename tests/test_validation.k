import std;
import kboot_validation from "..";

struct CreateWorkspaceInput {
    @kboot_validation::Required
    @kboot_validation::MinLen(3)
    @kboot_validation::MaxLen(32)
    name: u8[..63] = "",

    @kboot_validation::Required
    @kboot_validation::Slug
    slug: u8[..63] = "",

    @kboot_validation::Email
    owner_email: u8[..127] = "",

    @kboot_validation::OneOf("workspace_token,firebase,hybrid")
    auth_mode: u8[..31] = "workspace_token",

    @kboot_validation::Range(1, 500)
    max_agents: i64 = 10,

    @kboot_validation::PublicUrl
    webhook_url: u8[..127] = "",

    @kboot_validation::Sensitive
    api_secret: u8[..63] = "",
}

struct AllScalarsDto {
    a_i8: i8 = 0,
    a_i16: i16 = 0,
    a_i32: i32 = 0,
    a_i64: i64 = 0,
    a_u8: u8 = 0,
    a_u16: u16 = 0,
    a_u32: u32 = 0,
    a_u64: u64 = 0,
    a_f32: f32 = 0.0,
    a_f64: f64 = 0.0,
    a_bool: bool = false,
    @kboot_validation::Required @kboot_validation::MaxLen(16)
    a_str: u8[..31] = "",
}

fn main() {
    // 1. Valid input passes
    let good = CreateWorkspaceInput {
        name: "KSpace Core",
        slug: "kspace-core",
        owner_email: "roy@kense.ai",
        auth_mode: "hybrid",
        max_agents: 25,
        webhook_url: "https://hooks.kense.ai/events",
        api_secret: "ks_super_secret_999",
    };
    var bag = kboot_validation::ValidationBag { .. };
    assert(kboot_validation::validate(good, bag));
    assert(kboot_validation::bag_ok(bag));

    // 2. Sensitive field is automatically redacted from safe JSON logs!
    var safe_log: u8[>..] = [];
    kboot_validation::format_safe_json(good, safe_log);
    assert(find(safe_log, "ks_super_secret_999") < 0);
    assert(find(safe_log, "\"api_secret\":\"[REDACTED]\"") >= 0);
    assert(find(safe_log, "\"slug\":\"kspace-core\"") >= 0);

    // 3. Invalid input collects structured errors for every failed rule
    let bad = CreateWorkspaceInput {
        name: "ab",
        slug: "-bad--slug",
        owner_email: "bad-email",
        auth_mode: "unknown",
        max_agents: 999,
        webhook_url: "http://127.0.0.1:8000/internal",
        api_secret: "x",
    };
    assert(!kboot_validation::validate(bad, bag));
    assert(bag.errors.len == 6);

    var err422: u8[>..] = [];
    kboot_validation::bag_format_422_json(bag, err422);
    assert(find(err422, "\"code\":422") >= 0);
    assert(find(err422, "\"rule\":\"min_len\"") >= 0);
    assert(find(err422, "\"rule\":\"public_url\"") >= 0);

    // 4. Tri-state Patch<T>
    let p_miss: kboot_validation::Patch<i64> = kboot_validation::Patch<i64>.Missing;
    let p_null: kboot_validation::Patch<i64> = kboot_validation::Patch<i64>.Null;
    let p_val: kboot_validation::Patch<i64> = kboot_validation::Patch<i64>.Present { value: 7 };
    assert(kboot_validation::patch_is_missing(p_miss));
    assert(kboot_validation::patch_is_null(p_null));
    assert(kboot_validation::patch_is_present(p_val));

    // 5. SSRF URL guard (incl. 2-/3-part IPv4 shorthand & path CRLF injection)
    assert(kboot_validation::is_safe_public_url("https://kense.ai/hook"));
    assert(!kboot_validation::is_safe_public_url("http://169.254.169.254/latest/meta-data"));
    assert(!kboot_validation::is_safe_public_url("http://172.16.0.1/admin"));
    assert(!kboot_validation::is_safe_public_url("http://127.1/secret"));
    assert(!kboot_validation::is_safe_public_url("http://169.254.43518/latest/meta-data"));
    assert(!kboot_validation::is_safe_public_url("http://10.1/internal"));
    assert(!kboot_validation::is_safe_public_url("http://localhost.localdomain/admin"));
    assert(!kboot_validation::is_safe_public_url("https://kense.ai/ok\r\nX-Injected: 1"));
    assert(!kboot_validation::is_safe_public_url("https://kense.ai/ok\r\n"));
    assert(!kboot_validation::is_safe_public_url("http://192.0.2.1/doc"));
    assert(!kboot_validation::is_safe_public_url("http://kense.ai:+80/"));
    assert(!kboot_validation::is_safe_public_url("file:///etc/passwd"));

    // 5b. JSON decode hardening: trailing garbage, escaped keys, VT/FF whitespace, checked form errors & trailing CRLF
    var dto = CreateWorkspaceInput { .. };
    assert(!kboot_validation::from_json("{\"name\":\"abc\"} garbage", dto));
    assert(!kboot_validation::from_json("{\"\\u006eame\":\"abc\"}", dto));
    assert(!kboot_validation::from_json("\x0b{\"name\":\"abc\"}\x0c", dto));
    assert(!kboot_validation::from_json("{\"name\":\"0123456789012345678901234567890123456789012345678901234567890123456789\"}", dto));
    let _, form_ok = kboot_validation::from_urlencoded_checked("max_agents=notanint", dto);
    assert(!form_ok);
    let crlf_in = CreateWorkspaceInput { name: "KSpace", slug: "kspace", owner_email: "roy@kense.ai\r\n", webhook_url: "https://kense.ai/h\r\n", .. };
    var crlf_bag = kboot_validation::ValidationBag { .. };
    assert(!kboot_validation::validate(crlf_in, crlf_bag));

    // 6. Enterprise UUID & AlphaNum validators + Compile-time JSON Schema 2020-12 derivation
    assert(kboot_validation::is_valid_uuid("550e8400-e29b-41d4-a716-446655440000"));
    assert(!kboot_validation::is_valid_uuid("550e8400-e29b-41d4-a716-44665544000g"));
    assert(!kboot_validation::is_valid_uuid("not-a-uuid"));
    assert(kboot_validation::is_valid_alphanum("KBoot2026GA"));
    assert(!kboot_validation::is_valid_alphanum("KBoot-2026"));

    let schema_sample = CreateWorkspaceInput { .. };
    var schema: u8[>..] = [];
    kboot_validation::json_schema(schema_sample, schema);
    assert(find(schema[..], "\"type\":\"object\"") >= 0);
    assert(find(schema[..], "\"name\":{\"type\":\"string\",\"minLength\":3,\"maxLength\":32}") >= 0);
    assert(find(schema[..], "\"owner_email\":{\"type\":\"string\",\"format\":\"email\"}") >= 0);
    assert(find(schema[..], "\"max_agents\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":500}") >= 0);
    assert(find(schema[..], "\"auth_mode\":{\"type\":\"string\",\"enum\":[\"workspace_token\",\"firebase\",\"hybrid\"]}") >= 0);
    assert(find(schema[..], "\"webhook_url\":{\"type\":\"string\",\"format\":\"uri\"}") >= 0);
    assert(find(schema[..], "\"required\":[\"name\",\"slug\"]") >= 0);
    assert(find(schema[..], "api_secret") < 0); // @Sensitive excluded from schema!

    // Pass-3 regressions: standalone CRLF rejection, optional CTL-only field rejection, RFC 1035 email labels, u16/u8 codec
    assert(!kboot_validation::is_valid_email_fast("user@example.com\r\n"));
    assert(!kboot_validation::is_valid_slug_fast("my-slug\r\n"));
    assert(!kboot_validation::is_valid_uuid("550e8400-e29b-41d4-a716-446655440000\r\n"));
    assert(!kboot_validation::is_valid_alphanum("abc123\r\n"));
    assert(!kboot_validation::is_valid_email_fast("a@foo.-bar.com"));
    assert(!kboot_validation::is_valid_email_fast("a@b.c"));
    assert(!kboot_validation::is_valid_email_fast("a@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com"));
    var ctl_dto = CreateWorkspaceInput { name: "ValidName", slug: "valid-slug", owner_email: "\r\n", max_agents: 10, auth_mode: "hybrid", webhook_url: "https://example.com/h", .. };
    var ctl_bag = kboot_validation::ValidationBag { .. };
    assert(!kboot_validation::validate(ctl_dto, ctl_bag));

    // Pass-4 regressions: atomic from_json rollback on failure, non-finite float rejection, lone surrogate UTF-8 rejection, @PublicUrl DNS label/subdomain rules, numeric email TLD
    var intact_dto = CreateWorkspaceInput { name: "OrigName", max_agents: 7, .. };
    assert(!kboot_validation::from_json("{\"name\":\"Mutated\",\"max_agents\":\"bad_int\"}", intact_dto));
    assert(intact_dto.name[..] == "OrigName" && intact_dto.max_agents == 7);
    assert(!kboot_validation::from_json("{\"name\":\"\\uD800\"}", intact_dto));
    assert(!kboot_validation::is_safe_public_url("http://sub.localhost.localdomain/"));
    assert(!kboot_validation::is_safe_public_url("https://-.example.com/"));
    assert(!kboot_validation::is_safe_public_url("https://127.x/"));
    assert(!kboot_validation::is_valid_email_fast("a@b.12"));

    // Wave-1 coverage: all scalar types across to_json / from_json / json_schema_of / from_urlencoded_checked,
    // bag_clear, err_required/max_len/uuid/alphanum, 2B/4B UTF-8 valid & invalid, URL edge cases
    var sc = AllScalarsDto {
        a_i8: -7, a_i16: -300, a_i32: -70000, a_i64: -9000000000,
        a_u8: 200, a_u16: 50000, a_u32: 3000000000, a_u64: 9000000000,
        a_f32: 1.5, a_f64: 2.25, a_bool: true, a_str: "ok",
    };
    var sc_json: u8[>..] = [];
    kboot_validation::to_json(sc, sc_json);
    var sc2 = AllScalarsDto { .. };
    assert(kboot_validation::from_json(sc_json[..], sc2));
    assert(sc2.a_i8 == -7 && sc2.a_i16 == -300 && sc2.a_i32 == -70000 && sc2.a_i64 == -9000000000);
    assert(sc2.a_u8 == 200 && sc2.a_u16 == 50000 && sc2.a_u32 == 3000000000 && sc2.a_u64 == 9000000000);
    assert(sc2.a_bool && sc2.a_str[..] == "ok");

    // Bad scalar JSON values (out of range / wrong type / non-finite f32 / non-object body)
    var sc_bad = AllScalarsDto { .. };
    assert(!kboot_validation::from_json("{\"a_i8\":999}", sc_bad));
    assert(!kboot_validation::from_json("{\"a_i16\":99999}", sc_bad));
    assert(!kboot_validation::from_json("{\"a_i32\":99999999999}", sc_bad));
    assert(!kboot_validation::from_json("{\"a_u8\":-1}", sc_bad));
    assert(!kboot_validation::from_json("{\"a_u16\":70000}", sc_bad));
    assert(!kboot_validation::from_json("{\"a_u32\":-1}", sc_bad));
    assert(!kboot_validation::from_json("{\"a_u64\":-1}", sc_bad));
    assert(!kboot_validation::from_json("{\"a_f32\":\"bad\"}", sc_bad));
    assert(!kboot_validation::from_json("{\"a_bool\":123}", sc_bad));
    var b_json = kboot_validation::ValidationBag { .. };
    assert(!kboot_validation::bind_validate_json("[1,2,3]", sc_bad, b_json));
    assert(!kboot_validation::bag_ok(b_json));

    var sch: u8[>..] = [];
    kboot_validation::json_schema(sc, sch);
    assert(find(sch, "\"integer\"") >= 0 && find(sch, "\"number\"") >= 0 && find(sch, "\"boolean\"") >= 0);

    var sc_url = AllScalarsDto { .. };
    var b_url = kboot_validation::ValidationBag { .. };
    let form_ok = "a_i8=-5&a_i16=-12&a_i32=-100&a_i64=-200&a_u8=9&a_u16=10&a_u32=11&a_u64=12&a_f32=1.25&a_f64=3.5&a_bool=off&a_str=hi%2a%2A%ZZ";
    let n_url, ok_url = kboot_validation::from_urlencoded_checked(form_ok, sc_url);
    assert(ok_url && n_url == 12);
    assert(sc_url.a_i8 == -5 && sc_url.a_u64 == 12 && !sc_url.a_bool);
    var direct_url = AllScalarsDto { .. };
    assert(kboot_validation::from_urlencoded("a_i64=17&a_bool=on", direct_url) == 2);
    assert(direct_url.a_i64 == 17 && direct_url.a_bool);
    let _, bad_url = kboot_validation::from_urlencoded_checked("a_i8=999&a_i16=99999&a_i32=99999999999&a_i64=bad&a_u8=999&a_u16=99999&a_u32=99999999999&a_u64=bad&a_f32=NaN&a_bool=maybe", sc_url);
    assert(!bad_url);

    kboot_validation::bag_clear(b_url);
    assert(kboot_validation::bag_ok(b_url));
    kboot_validation::err_required(b_url, "f1");
    kboot_validation::err_max_len(b_url, "f2", 4);
    kboot_validation::err_uuid(b_url, "f3");
    kboot_validation::err_alphanum(b_url, "f4");
    assert(b_url.errors.len == 4);
    var sc_empty = AllScalarsDto { a_str: "", .. };
    var b_val = kboot_validation::ValidationBag { .. };
    assert(!kboot_validation::validate(sc_empty, b_val));
    sc_empty.a_str = "0123456789abcdef012345";
    assert(!kboot_validation::validate(sc_empty, b_val));

    // 2-byte and 4-byte UTF-8 valid & invalid sequences + PublicUrl edge cases
    var u_dto = AllScalarsDto { .. };
    assert(kboot_validation::from_json("{\"a_str\":\"caf\\u00e9 \\uD83D\\uDE00\"}", u_dto));
    var bad_u2: u8[>..] = [];
    bad_u2.append("{\"a_str\":\""); bad_u2.push(0xC3); bad_u2.push('x'); bad_u2.append("\"}");
    assert(!kboot_validation::from_json(bad_u2[..], u_dto));
    var bad_u4: u8[>..] = [];
    bad_u4.append("{\"a_str\":\""); bad_u4.push(0xF0); bad_u4.push(0x80); bad_u4.push(0x80); bad_u4.push(0x80); bad_u4.append("\"}");
    assert(!kboot_validation::from_json(bad_u4[..], u_dto));
    var bad_u4b: u8[>..] = [];
    bad_u4b.append("{\"a_str\":\""); bad_u4b.push(0xF4); bad_u4b.push(0x90); bad_u4b.push(0x80); bad_u4b.push(0x80); bad_u4b.append("\"}");
    assert(!kboot_validation::from_json(bad_u4b[..], u_dto));

    assert(!kboot_validation::is_safe_public_url("https://.example.com/"));
    assert(!kboot_validation::is_safe_public_url("https://a..b.com/"));
    assert(!kboot_validation::is_safe_public_url("https://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com/"));
    assert(kboot_validation::is_safe_public_url("https://api-1.example.com/v1"));

    // Cover u8[>..] overloads of json_encode_val, json_decode_val, kv_assign_val -> 100% fn coverage!
    var dyn_v: u8[>..] = [];
    assert(kboot_validation::kv_assign_val("hello-dyn", dyn_v) && dyn_v[..] == "hello-dyn");
    var dyn_j: u8[>..] = [];
    kboot_validation::json_encode_val(dyn_j, dyn_v);
    assert(dyn_j[..] == "\"hello-dyn\"");
    var dyn_r = json::reader("\"decoded-dyn\"");
    var dyn_ok = true;
    kboot_validation::json_decode_val(dyn_r, dyn_v, dyn_ok);
    assert(dyn_ok && dyn_v[..] == "decoded-dyn");

    // Pass-5 regressions: from_urlencoded_checked is transactional on error & enforces strict UTF-8; json_schema supports u8[>..]
    var tx_ws = CreateWorkspaceInput { name: "orig", max_agents: 42, .. };
    let _, tx_ok1 = kboot_validation::from_urlencoded_checked("name=changed&max_agents=not_an_int", tx_ws);
    assert(!tx_ok1 && tx_ws.name[..] == "orig" && tx_ws.max_agents == 42);
    let _, tx_ok2 = kboot_validation::from_urlencoded_checked("name=%FF%FE", tx_ws);
    assert(!tx_ok2 && tx_ws.name[..] == "orig");
    var dyn_bad: u8[>..] = [];
    assert(!kboot_validation::kv_assign_val("\xFF\xFE", dyn_bad));
    assert(kboot_validation::json_schema_type_name(dyn_v) == "string");

    // Fluent UFCS ValidationBag chaining verification
    var fbag = kboot_validation::ValidationBag { .. };
    assert(fbag.clear().ok());
    fbag.add("email", "required", "email is required")
        .add("age", "min", "must be >= 18");
    assert(!fbag.ok() && fbag.errors.len == 2);
    var f422: u8[>..] = [];
    fbag.format_422_json(f422);
    assert(find(f422, "\"field\":\"email\"") >= 0 && find(f422, "\"field\":\"age\"") >= 0);
    assert(fbag.to_error().is_err());

    // Functional predicate & DTO chaining on ValidationBag + Patch<T> combinators
    fbag.clear()
        .validate_dto(good)
        .check(true, "ok", "custom", "never")
        .check_required("abc", "name")
        .check_min_len("abc", 3, "name")
        .check_max_len("abc", 10, "name")
        .check_range(5, 1, 10, "qty")
        .check_email("a@b.co", "email")
        .check_slug("valid-slug", "slug")
        .check_public_url("https://kense.ai/ok", "url");
    assert(fbag.ok() && fbag.to_error().is_ok());

    fbag.clear()
        .check(false, "c", "custom", "failed")
        .check_required("   ", "req")
        .check_min_len("a", 3, "min")
        .check_max_len("abcdef", 3, "max")
        .check_range(99, 1, 10, "rng")
        .check_email("nope", "em")
        .check_slug("-bad-", "sl")
        .check_public_url("http://127.0.0.1/", "url");
    assert(fbag.errors.len == 8);

    assert(p_val.is_present() && p_null.is_null() && p_miss.is_missing());
    assert(p_val.unwrap_or(0) == 7 && p_miss.unwrap_or(99) == 99);
    var seen_p: i64 = 0;
    p_val.if_present() { v => seen_p = v; };
    p_miss.if_present() { v => seen_p = v + 100; };
    assert(seen_p == 7);

    print("kboot_validation tests passed");
}
