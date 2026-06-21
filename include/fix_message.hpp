#pragma once
#include <string_view>
#include <array>
#include <cstdint>
#include <cstring>

// Maximum FIX tags we care about — FIX 4.4 goes up to ~958
// We only need a subset for NOS + ER
static constexpr int MAX_TAG = 960;

// A parsed field: just a view into the receive buffer
struct Field {
    int             tag   = 0;
    std::string_view value;      // points directly into recv buffer — zero copy
    bool            present = false;
};

// ParseResult holds views into the buffer — buffer must outlive this struct
struct FixMessage {
    // Direct tag lookup: tags[tag].value gives you the value in O(1)
    // Only populated for tags we actually saw
    std::array<std::string_view, MAX_TAG> tags{};

    // Commonly accessed tags cached as typed fields
    std::string_view msg_type;       // tag 35
    std::string_view sender_comp;    // tag 49
    std::string_view target_comp;    // tag 56
    int              msg_seq_num = 0;// tag 34

    void clear() noexcept {
        // Don't memset the whole array — just reset what we set
        for (int t : seen_tags_) tags[t] = {};
        seen_tags_.clear();
        msg_type = {}; sender_comp = {}; target_comp = {};
        msg_seq_num = 0;
    }

    void set(int tag, std::string_view val) noexcept {
        if (tag >= 0 && tag < MAX_TAG) {
            tags[tag] = val;
            seen_tags_.push_back(tag);
        }
    }

private:
    // Track which tags were set so clear() is O(fields) not O(MAX_TAG)
    std::vector<int> seen_tags_;
};