#include "wrs_json.h"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>

namespace wrs::json {

// ---------------------------------------------------------------------------
// lifecycle
// ---------------------------------------------------------------------------
Value::Value(const Value& o) : type_(o.type_), b_(o.b_), n_(o.n_), intLike_(o.intLike_), s_(o.s_) {
    if (o.type_ == Array) { arr_ = new Arr(*o.arr_); }
    else if (o.type_ == Object) { obj_ = new Obj(*o.obj_); }
    else { arr_ = nullptr; obj_ = nullptr; }
}

Value::Value(Value&& o) noexcept
    : type_(o.type_), b_(o.b_), n_(o.n_), intLike_(o.intLike_),
      s_(std::move(o.s_)), arr_(o.arr_), obj_(o.obj_) {
    o.arr_ = nullptr;
    o.obj_ = nullptr;
    o.type_ = Null;
}

Value& Value::operator=(const Value& o) {
    if (this == &o) return *this;
    delete arr_; delete obj_;
    type_ = o.type_; b_ = o.b_; n_ = o.n_; intLike_ = o.intLike_; s_ = o.s_;
    if (o.type_ == Array) arr_ = new Arr(*o.arr_); else arr_ = nullptr;
    if (o.type_ == Object) obj_ = new Obj(*o.obj_); else obj_ = nullptr;
    return *this;
}

Value& Value::operator=(Value&& o) noexcept {
    if (this == &o) return *this;
    delete arr_; delete obj_;
    type_ = o.type_; b_ = o.b_; n_ = o.n_; intLike_ = o.intLike_;
    s_ = std::move(o.s_); arr_ = o.arr_; obj_ = o.obj_;
    o.arr_ = nullptr; o.obj_ = nullptr; o.type_ = Null;
    return *this;
}

Value::~Value() { delete arr_; delete obj_; }

// ---------------------------------------------------------------------------
// navigation
// ---------------------------------------------------------------------------
const Value* Value::find(std::string_view key) const {
    if (type_ != Object || !obj_) return nullptr;
    auto it = obj_->find(std::string(key));
    return (it == obj_->end()) ? nullptr : &it->second;
}
Value* Value::find(std::string_view key) {
    if (type_ != Object || !obj_) return nullptr;
    auto it = obj_->find(std::string(key));
    return (it == obj_->end()) ? nullptr : &it->second;
}

Value& Value::operator[](std::string_view key) {
    if (type_ != Object || !obj_) { delete arr_; delete obj_; type_ = Object; obj_ = new Obj(); }
    return (*obj_)[std::string(key)];
}

static Value g_empty;
const Value& Value::operator[](std::string_view key) const {
    const Value* v = find(key);
    return v ? *v : g_empty;
}

Value& Value::operator[](size_t i) {
    if (type_ != Array || !arr_) { delete arr_; delete obj_; type_ = Array; arr_ = new Arr(); }
    if (arr_->size() <= i) arr_->resize(i + 1);
    return (*arr_)[i];
}
const Value& Value::operator[](size_t i) const {
    if (type_ == Array && arr_ && i < arr_->size()) return (*arr_)[i];
    return g_empty;
}

size_t Value::size() const {
    if (type_ == Array && arr_) return arr_->size();
    if (type_ == Object && obj_) return obj_->size();
    return 0;
}

void Value::push_back(const Value& v) {
    if (type_ != Array || !arr_) { delete arr_; delete obj_; type_ = Array; arr_ = new Arr(); }
    arr_->push_back(v);
}
void Value::set(std::string_view key, const Value& v) { (*this)[key] = v; }

// ---------------------------------------------------------------------------
// parser
// ---------------------------------------------------------------------------
namespace {
struct Parser {
    const char* p;
    const char* end;
    std::string* err;

    void skipWs() { while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) ++p; }
    bool fail(const char* msg) { if (err && err->empty()) *err = msg; return false; }

    bool parseValue(Value& out) {
        skipWs();
        if (p >= end) return fail("unexpected end");
        switch (*p) {
            case '{': return parseObject(out);
            case '[': return parseArray(out);
            case '"': { std::string s; if (!parseString(s)) return false; out = Value::StrVal(s); return true; }
            case 't': if (match("true")) { out = Value::BoolVal(true); return true; } return fail("bad literal");
            case 'f': if (match("false")) { out = Value::BoolVal(false); return true; } return fail("bad literal");
            case 'n': if (match("null")) { out = Value::NullVal(); return true; } return fail("bad literal");
            default: return parseNumber(out);
        }
    }

    bool match(const char* lit) {
        size_t n = std::strlen(lit);
        if ((size_t)(end - p) < n || std::strncmp(p, lit, n) != 0) return false;
        p += n; return true;
    }

    bool parseString(std::string& out) {
        if (*p != '"') return fail("expected string");
        ++p;
        out.clear();
        while (p < end) {
            char c = *p++;
            if (c == '"') return true;
            if (c == '\\') {
                if (p >= end) return fail("bad escape");
                char e = *p++;
                switch (e) {
                    case '"': out += '"'; break;
                    case '\\': out += '\\'; break;
                    case '/': out += '/'; break;
                    case 'b': out += '\b'; break;
                    case 'f': out += '\f'; break;
                    case 'n': out += '\n'; break;
                    case 'r': out += '\r'; break;
                    case 't': out += '\t'; break;
                    case 'u': {
                        if (end - p < 4) return fail("bad \\u");
                        unsigned cp = 0;
                        for (int i = 0; i < 4; ++i) {
                            char h = *p++;
                            cp <<= 4;
                            if (h >= '0' && h <= '9') cp |= (h - '0');
                            else if (h >= 'a' && h <= 'f') cp |= (h - 'a' + 10);
                            else if (h >= 'A' && h <= 'F') cp |= (h - 'A' + 10);
                            else return fail("bad hex");
                        }
                        // encode as UTF-8
                        if (cp < 0x80) out += (char)cp;
                        else if (cp < 0x800) { out += (char)(0xC0 | (cp >> 6)); out += (char)(0x80 | (cp & 0x3F)); }
                        else { out += (char)(0xE0 | (cp >> 12)); out += (char)(0x80 | ((cp >> 6) & 0x3F)); out += (char)(0x80 | (cp & 0x3F)); }
                        break;
                    }
                    default: return fail("bad escape char");
                }
            } else {
                out += c;
            }
        }
        return fail("unterminated string");
    }

    bool parseNumber(Value& out) {
        const char* start = p;
        bool isInt = true;
        if (p < end && (*p == '-')) ++p;
        while (p < end && *p >= '0' && *p <= '9') ++p;
        if (p < end && *p == '.') { isInt = false; ++p; while (p < end && *p >= '0' && *p <= '9') ++p; }
        if (p < end && (*p == 'e' || *p == 'E')) {
            isInt = false; ++p;
            if (p < end && (*p == '+' || *p == '-')) ++p;
            while (p < end && *p >= '0' && *p <= '9') ++p;
        }
        if (p == start) return fail("bad number");
        char buf[128];
        size_t len = (size_t)(p - start);
        if (len >= sizeof(buf)) return fail("number too long");
        std::memcpy(buf, start, len);
        buf[len] = 0;
        out = isInt ? Value::IntVal(std::strtoll(buf, nullptr, 10))
                    : Value::DoubleVal(std::strtod(buf, nullptr));
        return true;
    }

    bool parseObject(Value& out) {
        ++p; // {
        Value obj = Value::MakeObject();
        skipWs();
        if (p < end && *p == '}') { ++p; out = std::move(obj); return true; }
        while (true) {
            skipWs();
            std::string key;
            if (!parseString(key)) return fail("bad object key");
            skipWs();
            if (p >= end || *p != ':') return fail("expected ':'");
            ++p;
            Value v;
            if (!parseValue(v)) return false;
            obj.set(key, std::move(v));
            skipWs();
            if (p >= end) return fail("unterminated object");
            if (*p == ',') { ++p; continue; }
            if (*p == '}') { ++p; out = std::move(obj); return true; }
            return fail("expected ',' or '}'");
        }
    }

    bool parseArray(Value& out) {
        ++p; // [
        Value arr = Value::MakeArray();
        skipWs();
        if (p < end && *p == ']') { ++p; out = std::move(arr); return true; }
        while (true) {
            Value v;
            if (!parseValue(v)) return false;
            arr.push_back(std::move(v));
            skipWs();
            if (p >= end) return fail("unterminated array");
            if (*p == ',') { ++p; continue; }
            if (*p == ']') { ++p; out = std::move(arr); return true; }
            return fail("expected ',' or ']'");
        }
    }
};
} // namespace

bool Value::Parse(std::string_view text, Value& out, std::string* err) {
    Parser ps{ text.data(), text.data() + text.size(), err };
    Value v;
    if (!ps.parseValue(v)) return false;
    ps.skipWs();
    if (ps.p != ps.end) { if (err && err->empty()) *err = "trailing content"; return false; }
    out = std::move(v);
    return true;
}

// ---------------------------------------------------------------------------
// serializer
// ---------------------------------------------------------------------------
static void escapeString(const std::string& s, std::ostringstream& os) {
    os << '"';
    for (unsigned char c : s) {
        switch (c) {
            case '"': os << "\\\""; break;
            case '\\': os << "\\\\"; break;
            case '\b': os << "\\b"; break;
            case '\f': os << "\\f"; break;
            case '\n': os << "\\n"; break;
            case '\r': os << "\\r"; break;
            case '\t': os << "\\t"; break;
            default:
                if (c < 0x20) { char b[8]; std::snprintf(b, sizeof(b), "\\u%04x", c); os << b; }
                else os << (char)c;
        }
    }
    os << '"';
}

std::string Value::Dump() const {
    std::ostringstream os;
    switch (type_) {
        case Null: os << "null"; break;
        case Bool: os << (b_ ? "true" : "false"); break;
        case Number:
            if (intLike_ && std::isfinite(n_) && n_ == std::floor(n_)) {
                os << (int64_t)n_;
            } else {
                os << n_;
            }
            break;
        case String: escapeString(s_, os); break;
        case Array: {
            os << '[';
            bool first = true;
            if (arr_) for (const auto& v : *arr_) {
                if (!first) os << ','; first = false;
                os << v.Dump();
            }
            os << ']';
            break;
        }
        case Object: {
            os << '{';
            bool first = true;
            if (obj_) for (const auto& kv : *obj_) {
                if (!first) os << ','; first = false;
                escapeString(kv.first, os);
                os << ':' << kv.second.Dump();
            }
            os << '}';
            break;
        }
    }
    return os.str();
}

} // namespace wrs::json
