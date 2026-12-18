// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "s7cp/Errors.h"

namespace s7cp::core {

/// Growable big-endian byte writer. S7comm-plus is big-endian on the wire for
/// the fixed-width fields; VLQ fields are handled separately in Vlq.h.
class ByteWriter {
public:
    void u8(uint8_t v) { _buf.push_back(v); }

    void u16(uint16_t v) {
        _buf.push_back(static_cast<uint8_t>(v >> 8));
        _buf.push_back(static_cast<uint8_t>(v));
    }

    void u32(uint32_t v) {
        _buf.push_back(static_cast<uint8_t>(v >> 24));
        _buf.push_back(static_cast<uint8_t>(v >> 16));
        _buf.push_back(static_cast<uint8_t>(v >> 8));
        _buf.push_back(static_cast<uint8_t>(v));
    }

    void u64(uint64_t v) {
        for (int shift = 56; shift >= 0; shift -= 8)
            _buf.push_back(static_cast<uint8_t>(v >> shift));
    }

    void bytes(const uint8_t* p, size_t n) { _buf.insert(_buf.end(), p, p + n); }
    void bytes(const std::vector<uint8_t>& v) { bytes(v.data(), v.size()); }
    void str(const std::string& s) { bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size()); }

    /// Overwrite two bytes at an earlier position (used to backpatch lengths).
    void patchU16(size_t pos, uint16_t v) {
        _buf[pos] = static_cast<uint8_t>(v >> 8);
        _buf[pos + 1] = static_cast<uint8_t>(v);
    }

    size_t size() const { return _buf.size(); }
    const std::vector<uint8_t>& data() const { return _buf; }
    std::vector<uint8_t>& data() { return _buf; }

private:
    std::vector<uint8_t> _buf;
};

/// Non-owning big-endian reader with a moving cursor. Throws S7cpException
/// (Error::ShortRead) rather than reading out of bounds.
class ByteReader {
public:
    ByteReader(const uint8_t* p, size_t n) : _p(p), _n(n) {}
    explicit ByteReader(const std::vector<uint8_t>& v) : _p(v.data()), _n(v.size()) {}

    uint8_t u8() {
        need(1);
        return _p[_pos++];
    }

    uint16_t u16() {
        need(2);
        uint16_t v = (static_cast<uint16_t>(_p[_pos]) << 8) | _p[_pos + 1];
        _pos += 2;
        return v;
    }

    uint32_t u32() {
        need(4);
        uint32_t v = (static_cast<uint32_t>(_p[_pos]) << 24) |
                     (static_cast<uint32_t>(_p[_pos + 1]) << 16) |
                     (static_cast<uint32_t>(_p[_pos + 2]) << 8) |
                     _p[_pos + 3];
        _pos += 4;
        return v;
    }

    // Little-endian variants (type-info fields are stored LE on the wire).
    uint16_t u16le() {
        need(2);
        uint16_t v = static_cast<uint16_t>(_p[_pos]) | (static_cast<uint16_t>(_p[_pos + 1]) << 8);
        _pos += 2;
        return v;
    }

    uint32_t u32le() {
        need(4);
        uint32_t v = static_cast<uint32_t>(_p[_pos]) |
                     (static_cast<uint32_t>(_p[_pos + 1]) << 8) |
                     (static_cast<uint32_t>(_p[_pos + 2]) << 16) |
                     (static_cast<uint32_t>(_p[_pos + 3]) << 24);
        _pos += 4;
        return v;
    }

    uint64_t u64() {
        need(8);
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v = (v << 8) | _p[_pos + i];
        _pos += 8;
        return v;
    }

    std::vector<uint8_t> bytes(size_t n) {
        need(n);
        std::vector<uint8_t> v(_p + _pos, _p + _pos + n);
        _pos += n;
        return v;
    }

    void skip(size_t n) {
        need(n);
        _pos += n;
    }

    // Raw access for the VLQ decoder, which reads one octet at a time.
    bool eof() const { return _pos >= _n; }
    size_t remaining() const { return _n - _pos; }
    size_t pos() const { return _pos; }
    const uint8_t* cursor() const { return _p + _pos; }
    void advance(size_t n) { need(n); _pos += n; }

private:
    void need(size_t n) const {
        // Compare against the remainder rather than `_pos + n` so a huge n
        // (e.g. a hostile wire-decoded length) cannot wrap around.
        if (n > _n - _pos)
            throw S7cpException(Error::ShortRead, "ByteReader: short read");
    }

    const uint8_t* _p;
    size_t _n;
    size_t _pos = 0;
};

} // namespace s7cp::core
