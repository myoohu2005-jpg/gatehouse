// sift: fast indicator scanner for exported security logs.
//
// Reads log exports (JSON, JSONL, CSV, plain text) line by line and pulls out:
//   - IPv4 addresses (classified as public, private, loopback or documentation)
//   - URLs
//   - MD5 / SHA-1 / SHA-256 hashes
//   - PowerShell -EncodedCommand payloads, decoded from Base64 UTF-16LE
//   - lines that mention Windows tools attackers often abuse (LOLBins)
//   - lines that contain any string from a watchlist file
// and prints one JSON report to stdout.
//
// No regex library: each indicator is matched by a small hand-written scanner, so a
// few hundred MB of logs take seconds. Built with no dependencies beyond the C++17
// standard library, for Windows, Linux and macOS (see build.sh).
//
//   sift [--watchlist FILE] [--max-items N] FILE [FILE...]
//   sift --version

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

static const char* VERSION = "sift 1.0.0";

namespace {

bool is_digit(char c) { return c >= '0' && c <= '9'; }
bool is_hex(char c) { return is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
bool is_alpha(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
bool is_alnum(char c) { return is_digit(c) || is_alpha(c); }
bool is_b64(char c) { return is_alnum(c) || c == '+' || c == '/' || c == '='; }
bool is_space(char c) { return c == ' ' || c == '\t'; }
char lower(char c) { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c; }

std::string to_lower(const std::string& s) {
    std::string out(s);
    std::transform(out.begin(), out.end(), out.begin(), lower);
    return out;
}

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04x", c);
                    out += buf;
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
    return out;
}

// ---------------------------------------------------------------- IPv4

const char* classify_ip(int a, int b, int c) {
    if (a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168)) return "private";
    if (a == 127) return "loopback";
    if (a == 169 && b == 254) return "link-local";
    if ((a == 192 && b == 0 && c == 2) || (a == 198 && b == 51 && c == 100) || (a == 203 && b == 0 && c == 113))
        return "documentation";
    if (a == 0 || a >= 224 || (a == 100 && b >= 64 && b <= 127)) return "reserved";
    return "public";
}

// Try to read an IPv4 address starting at line[i]. On success sets `len` and the octets.
bool read_ipv4(const std::string& line, size_t i, size_t& len, int oct[4]) {
    if (i > 0 && (is_alnum(line[i - 1]) || line[i - 1] == '.')) return false;
    size_t p = i;
    for (int k = 0; k < 4; ++k) {
        size_t start = p;
        int value = 0;
        while (p < line.size() && is_digit(line[p]) && p - start < 4) value = value * 10 + (line[p++] - '0');
        size_t digits = p - start;
        if (digits == 0 || digits > 3 || value > 255) return false;
        if (digits > 1 && line[start] == '0') return false;  // no leading zeros
        oct[k] = value;
        if (k < 3) {
            if (p >= line.size() || line[p] != '.') return false;
            ++p;
        }
    }
    if (p < line.size() && (is_alnum(line[p]) || (line[p] == '.' && p + 1 < line.size() && is_digit(line[p + 1]))))
        return false;
    len = p - i;
    return true;
}

// ---------------------------------------------------------------- Base64 / PowerShell

int b64_value(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

std::string decode_utf16le_b64(const std::string& b64) {
    std::vector<unsigned char> bytes;
    uint32_t buffer = 0;
    int bits = 0;
    for (char c : b64) {
        int v = b64_value(c);
        if (v < 0) break;  // '=' padding or end
        buffer = (buffer << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            bytes.push_back(static_cast<unsigned char>((buffer >> bits) & 0xFF));
        }
    }
    std::string out;
    for (size_t i = 0; i + 1 < bytes.size(); i += 2) {
        unsigned code = bytes[i] | (bytes[i + 1] << 8);
        if (code == 0) continue;
        out += (code < 0x80) ? static_cast<char>(code) : '?';
    }
    return out;
}

// Looks for " -e<letters> <base64 of 20+ chars>" (also /e). Returns the Base64 blob or "".
std::string find_encoded_command(const std::string& line, size_t i, size_t& consumed) {
    if (i == 0 || !is_space(line[i - 1])) return "";
    if (line[i] != '-' && line[i] != '/') return "";
    size_t p = i + 1;
    if (p >= line.size() || lower(line[p]) != 'e') return "";
    while (p < line.size() && is_alpha(line[p])) ++p;
    size_t flag_len = p - (i + 1);
    if (flag_len > 14) return "";  // longest is -encodedcommand
    if (p >= line.size() || !is_space(line[p])) return "";
    while (p < line.size() && is_space(line[p])) ++p;
    size_t start = p;
    while (p < line.size() && is_b64(line[p])) ++p;
    if (p - start < 20) return "";
    consumed = p - i;
    return line.substr(start, p - start);
}

// ---------------------------------------------------------------- Report

struct Hit {
    size_t count = 0;
    std::string first_file;
    size_t first_line = 0;
    std::string extra;
};

struct Report {
    std::map<std::string, Hit> ips, urls, hashes, encoded, tools, watch;
    size_t lines = 0, bytes = 0;
    std::vector<std::string> files, errors;

    static void add(std::map<std::string, Hit>& m, const std::string& key, const std::string& file,
                    size_t line, const std::string& extra = "") {
        Hit& h = m[key];
        if (h.count++ == 0) {
            h.first_file = file;
            h.first_line = line;
            h.extra = extra;
        }
    }
};

const std::vector<std::string> LOLBINS = {
    "certutil", "mshta", "rundll32", "regsvr32", "bitsadmin", "vssadmin", "bcdedit", "wbadmin",
    "wevtutil", "schtasks", "comsvcs", "procdump", "wmic", "msbuild", "installutil", "cmstp",
};

void scan_line(const std::string& line, const std::string& file, size_t lineno,
               const std::vector<std::string>& watchlist, Report& r) {
    const std::string low = to_lower(line);
    size_t n = line.size();

    for (size_t i = 0; i < n; ++i) {
        char c = line[i];

        if (is_digit(c)) {
            size_t len;
            int o[4];
            if (read_ipv4(line, i, len, o)) {
                Report::add(r.ips, line.substr(i, len), file, lineno, classify_ip(o[0], o[1], o[2]));
                i += len - 1;
                continue;
            }
        }

        if ((c == 'h' || c == 'H') && (low.compare(i, 7, "http://") == 0 || low.compare(i, 8, "https://") == 0)) {
            size_t p = i;
            while (p < n && line[p] != ' ' && line[p] != '\t' && line[p] != '"' && line[p] != '\'' &&
                   line[p] != '<' && line[p] != '>' && line[p] != ')' && line[p] != ']' && line[p] != ',' &&
                   line[p] != '\\')
                ++p;
            if (p - i > 10) Report::add(r.urls, line.substr(i, p - i), file, lineno);
            i = p;
            continue;
        }

        if (c == '-' || c == '/') {
            size_t consumed = 0;
            std::string blob = find_encoded_command(line, i, consumed);
            if (!blob.empty()) {
                std::string decoded = decode_utf16le_b64(blob);
                if (decoded.size() > 400) decoded = decoded.substr(0, 400) + "...";
                std::string key = blob.size() > 60 ? blob.substr(0, 60) + "..." : blob;
                Report::add(r.encoded, key, file, lineno, decoded);
                i += consumed - 1;
                continue;
            }
        }

        if (is_hex(c) && (i == 0 || !is_alnum(line[i - 1]))) {
            size_t p = i;
            bool letter = false, digit = false;
            while (p < n && is_hex(line[p])) {
                letter |= is_alpha(line[p]);
                digit |= is_digit(line[p]);
                ++p;
            }
            size_t len = p - i;
            if ((p == n || !is_alnum(line[p])) && letter && digit) {
                const char* kind = len == 32 ? "md5" : len == 40 ? "sha1" : len == 64 ? "sha256" : nullptr;
                if (kind) Report::add(r.hashes, to_lower(line.substr(i, len)), file, lineno, kind);
            }
            i = p > i ? p - 1 : i;
        }
    }

    for (const auto& tool : LOLBINS)
        if (low.find(tool) != std::string::npos) Report::add(r.tools, tool, file, lineno);
    for (const auto& w : watchlist)
        if (low.find(w) != std::string::npos) Report::add(r.watch, w, file, lineno);
}

void print_hits(std::ostream& out, const char* name, const std::map<std::string, Hit>& m,
                const char* extra_name, size_t max_items) {
    std::vector<std::pair<std::string, Hit>> items(m.begin(), m.end());
    std::stable_sort(items.begin(), items.end(),
                     [](const auto& a, const auto& b) { return a.second.count > b.second.count; });
    out << "  \"" << name << "\": {\"unique\": " << items.size() << ", \"items\": [";
    for (size_t k = 0; k < items.size() && k < max_items; ++k) {
        const auto& [key, h] = items[k];
        out << (k ? ",\n" : "\n") << "    {\"value\": \"" << json_escape(key) << "\", \"count\": " << h.count
            << ", \"first_seen\": \"" << json_escape(h.first_file) << ":" << h.first_line << "\"";
        if (extra_name) out << ", \"" << extra_name << "\": \"" << json_escape(h.extra) << "\"";
        out << "}";
    }
    out << (items.empty() ? "]}" : "\n  ]}");
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::string> files, watchlist;
    size_t max_items = 50;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--version") {
            std::cout << VERSION << "\n";
            return 0;
        } else if (a == "--watchlist" && i + 1 < argc) {
            std::ifstream wf(argv[++i]);
            if (!wf) {
                std::cerr << "cannot open watchlist " << argv[i] << "\n";
                return 2;
            }
            std::string w;
            while (std::getline(wf, w)) {
                while (!w.empty() && (w.back() == '\r' || w.back() == ' ')) w.pop_back();
                if (!w.empty() && w[0] != '#') watchlist.push_back(to_lower(w));
            }
        } else if (a == "--max-items" && i + 1 < argc) {
            max_items = static_cast<size_t>(std::stoul(argv[++i]));
        } else if (a == "-h" || a == "--help") {
            std::cout << "usage: sift [--watchlist FILE] [--max-items N] FILE [FILE...]\n";
            return 0;
        } else {
            files.push_back(a);
        }
    }
    if (files.empty()) {
        std::cerr << "usage: sift [--watchlist FILE] [--max-items N] FILE [FILE...]\n";
        return 2;
    }

    auto t0 = std::chrono::steady_clock::now();
    Report r;
    std::string line;
    for (const auto& f : files) {
        std::ifstream in(f, std::ios::binary);
        if (!in) {
            r.errors.push_back("cannot open " + f);
            continue;
        }
        r.files.push_back(f);
        size_t lineno = 0;
        while (std::getline(in, line)) {
            ++lineno;
            r.bytes += line.size() + 1;
            if (!line.empty() && line.back() == '\r') line.pop_back();
            scan_line(line, f, lineno, watchlist, r);
        }
        r.lines += lineno;
    }
    double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();

    std::ostringstream out;
    out << "{\n  \"tool\": \"" << VERSION << "\",\n  \"files\": [";
    for (size_t k = 0; k < r.files.size(); ++k) out << (k ? ", " : "") << "\"" << json_escape(r.files[k]) << "\"";
    out << "],\n  \"errors\": [";
    for (size_t k = 0; k < r.errors.size(); ++k) out << (k ? ", " : "") << "\"" << json_escape(r.errors[k]) << "\"";
    char timing[64];
    std::snprintf(timing, sizeof timing, "%.2f", ms);
    out << "],\n  \"lines\": " << r.lines << ",\n  \"bytes\": " << r.bytes << ",\n  \"milliseconds\": " << timing
        << ",\n";
    print_hits(out, "ipv4", r.ips, "scope", max_items);
    out << ",\n";
    print_hits(out, "urls", r.urls, nullptr, max_items);
    out << ",\n";
    print_hits(out, "hashes", r.hashes, "type", max_items);
    out << ",\n";
    print_hits(out, "encoded_powershell", r.encoded, "decoded", max_items);
    out << ",\n";
    print_hits(out, "lolbins", r.tools, nullptr, max_items);
    out << ",\n";
    print_hits(out, "watchlist", r.watch, nullptr, max_items);
    out << "\n}\n";
    std::cout << out.str();
    return r.files.empty() ? 1 : 0;
}
