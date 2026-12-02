// WRS — minimal JSON value: parse, inspect, build, serialize.
// Deliberately small and dependency-free; enough for the NAS REST contract.
#pragma once

#include <string>
#include <string_view>
#include <vector>
#include <map>
#include <cstdint>

namespace wrs::json {

class Value {
public:
    enum Type { Null, Bool, Number, String, Array, Object };

    Value() : type_(Null), b_(false), n_(0), intLike_(true) {}
    static Value MakeObject() { Value v; v.type_ = Object; v.obj_ = new Obj(); return v; }
    static Value MakeArray()  { Value v; v.type_ = Array; v.arr_ = new Arr(); return v; }

    Value(const Value& o);
    Value(Value&& o) noexcept;
    Value& operator=(const Value& o);
    Value& operator=(Value&& o) noexcept;
    ~Value();

    // ---- type ----
    Type type() const { return type_; }
    bool isNull()   const { return type_ == Null; }
    bool isBool()   const { return type_ == Bool; }
    bool isNumber() const { return type_ == Number; }
    bool isString() const { return type_ == String; }
    bool isArray()  const { return type_ == Array; }
    bool isObject() const { return type_ == Object; }

    // ---- scalars ----
    bool asBool() const { return b_; }
    double asDouble() const { return n_; }
    int64_t asInt() const { return static_cast<int64_t>(n_); }
    const std::string& asString() const { return s_; }

    // ---- container navigation (returns nullptr when absent / wrong type) ----
    const Value* find(std::string_view key) const;
    Value* find(std::string_view key);
    Value& operator[](std::string_view key);       // creates if missing (object)
    const Value& operator[](std::string_view key) const; // static empty null if missing
    Value& operator[](size_t i);                   // array element
    const Value& operator[](size_t i) const;
    size_t size() const;                            // array size / object member count

    // ---- builders ----
    static Value NullVal() { return Value(); }
    static Value BoolVal(bool b) { Value v; v.type_ = Bool; v.b_ = b; return v; }
    static Value IntVal(int64_t n) { Value v; v.type_ = Number; v.n_ = (double)n; v.intLike_ = true; return v; }
    static Value DoubleVal(double n) { Value v; v.type_ = Number; v.n_ = n; v.intLike_ = false; return v; }
    static Value StrVal(std::string_view s) { Value v; v.type_ = String; v.s_ = std::string(s); return v; }

    void push_back(const Value& v);                 // array append
    void set(std::string_view key, const Value& v); // object insert/overwrite

    // ---- parse / serialize ----
    static bool Parse(std::string_view text, Value& out, std::string* err = nullptr);
    std::string Dump() const;

private:
    using Arr = std::vector<Value>;
    using Obj = std::map<std::string, Value>;

    Type type_;
    bool b_;
    double n_;
    bool intLike_;
    std::string s_;
    Arr* arr_ = nullptr;
    Obj* obj_ = nullptr;
};

} // namespace wrs::json
