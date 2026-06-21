#pragma once
#include "fix_message.hpp"

enum class ParseResult {
    Ok,
    Incomplete,     // need more bytes
    InvalidChecksum,
    MalformedTag,
    BufferTooSmall,
};

class FixParser {
public:
    // Parse one complete FIX message from [data, data+len).
    // Returns number of bytes consumed, or 0 if incomplete.
    // msg is populated in-place — zero allocation.
    ParseResult parse(const char* data, std::size_t len,
                      FixMessage& msg, std::size_t& consumed) noexcept
    {
        consumed = 0;
        if (len < MIN_FIX_LEN_) return ParseResult::Incomplete;

        // Step 1: find message end — scan for tag 10= (checksum, always last)
        const char* end = find_tag10_end(data, len);
        if (!end) return ParseResult::Incomplete;

        consumed = static_cast<std::size_t>(end - data);
        msg.clear();

        // Step 2: scan tag=value\x01 pairs
        const char* p   = data;
        const char* msg_end = end;
        uint8_t checksum_accum = 0;

        while (p < msg_end) {
            // Find '='
            const char* eq = static_cast<const char*>(
                memchr(p, '=', static_cast<std::size_t>(msg_end - p)));
            if (!eq) return ParseResult::MalformedTag;

            // Parse tag number — avoid atoi (touches libc)
            int tag = 0;
            for (const char* c = p; c < eq; ++c) {
                if (*c < '0' || *c > '9') return ParseResult::MalformedTag;
                tag = tag * 10 + (*c - '0');
            }

            // Find SOH delimiter
            const char* soh = static_cast<const char*>(
                memchr(eq + 1, '\x01', static_cast<std::size_t>(msg_end - eq - 1)));
            if (!soh) return ParseResult::MalformedTag;

            // Accumulate checksum (all bytes up to but not including tag 10)
            if (tag != 10) {
                for (const char* c = p; c <= soh; ++c)
                    checksum_accum += static_cast<uint8_t>(*c);
            }

            std::string_view val{eq + 1,
                static_cast<std::size_t>(soh - eq - 1)};

            msg.set(tag, val);

            // Cache hot fields
            if      (tag == 35) msg.msg_type    = val;
            else if (tag == 49) msg.sender_comp  = val;
            else if (tag == 56) msg.target_comp  = val;
            else if (tag == 34) msg.msg_seq_num  = fast_atoi(val);

            p = soh + 1;
        }

        // Step 3: verify checksum
        std::string_view cs_val = msg.tags[10];
        if (cs_val.empty()) return ParseResult::MalformedTag;
        int expected = fast_atoi(cs_val);
        if ((checksum_accum & 0xFF) != expected)
            return ParseResult::InvalidChecksum;

        return ParseResult::Ok;
    }

private:
    static constexpr std::size_t MIN_FIX_LEN_ = 20;

    // Find the end of the message: past tag 10=NNN\x01
    static const char* find_tag10_end(const char* data,
                                      std::size_t len) noexcept {
        // Tag 10 always starts with '\x0110='
        const char needle[] = "\x01" "10=";
        const char* p = static_cast<const char*>(
            memmem(data, len, needle, 4));
        if (!p) return nullptr;
        // Skip past 10=NNN\x01 — checksum is exactly 3 digits
        const char* val_start = p + 4;
        if (val_start + 4 > data + len) return nullptr;
        const char* soh = static_cast<const char*>(
            memchr(val_start, '\x01',
                   static_cast<std::size_t>(data + len - val_start)));
        return soh ? soh + 1 : nullptr;
    }

    static int fast_atoi(std::string_view sv) noexcept {
        int result = 0;
        for (char c : sv) result = result * 10 + (c - '0');
        return result;
    }
};