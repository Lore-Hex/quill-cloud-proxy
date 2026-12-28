#pragma once
#include <string>
#include <string_view>

// The direct-answer template has already closed the reasoning block. Reject
// control delimiters even when ordinary tokens spell them across a boundary.
struct WalnutText {
    std::string tail;

    bool allows(const char *piece, size_t size) const {
        // Every forbidden marker starts with '<'. Most of the 40 candidates
        // per step need neither a temporary string nor seven substring scans.
        if (tail.find('<') == std::string::npos &&
            std::string_view(piece, size).find('<') == std::string_view::npos) return true;
        std::string next = tail;
        next.append(piece, size);
        for (const char *marker : {"<|", "<think>", "</think>", "<tool_call>",
                                   "</tool_call>", "<tool_response>", "</tool_response>"}) {
            if (next.find(marker) != std::string::npos) return false;
        }
        return true;
    }

    void commit(const char *piece, size_t size) {
        constexpr size_t keep = sizeof("</tool_response>") - 2;
        tail.append(piece, size);
        if (tail.size() > keep) tail.erase(0, tail.size() - keep);
    }
};
