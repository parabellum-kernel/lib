const std = @import("std");

fn isIdentChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_';
}

fn isHexDigit(c: u8) bool {
    return std.ascii.isHex(c);
}

fn appendSpaceIfNeeded(out: *std.ArrayListUnmanaged(u8), allocator: std.mem.Allocator) !void {
    if (out.items.len > 0 and out.items[out.items.len - 1] != ' ') {
        try out.append(allocator, ' ');
    }
}

/// Canonicalizes SQL statements before metrics/tracing so literals, bind
/// parameters, and `IN (...)` lists never explode cardinality or leak PII/secrets.
pub fn fingerprint(allocator: std.mem.Allocator, raw_sql: []const u8) ![]u8 {
    var tokens: std.ArrayListUnmanaged(u8) = .empty;
    defer tokens.deinit(allocator);

    var i: usize = 0;
    while (i < raw_sql.len) {
        const c = raw_sql[i];

        // Collapse whitespace to single space.
        if (std.ascii.isWhitespace(c)) {
            try appendSpaceIfNeeded(&tokens, allocator);
            i += 1;
            continue;
        }

        // Single-quoted string literal (handles escaped '').
        if (c == '\'') {
            i += 1;
            while (i < raw_sql.len) {
                if (raw_sql[i] == '\'') {
                    if (i + 1 < raw_sql.len and raw_sql[i + 1] == '\'') {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            try tokens.append(allocator, '?');
            continue;
        }

        // Double-quoted or backtick identifiers: preserve verbatim.
        if (c == '"' or c == '`') {
            const quote = c;
            try tokens.append(allocator, quote);
            i += 1;
            while (i < raw_sql.len) {
                try tokens.append(allocator, raw_sql[i]);
                if (raw_sql[i] == quote) {
                    if (i + 1 < raw_sql.len and raw_sql[i + 1] == quote) {
                        i += 1;
                        try tokens.append(allocator, raw_sql[i]);
                        i += 1;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }

        // Numbered bind parameters: $1, $23
        if (c == '$' and i + 1 < raw_sql.len and std.ascii.isDigit(raw_sql[i + 1])) {
            i += 1;
            while (i < raw_sql.len and std.ascii.isDigit(raw_sql[i])) : (i += 1) {}
            try tokens.append(allocator, '?');
            continue;
        }

        // Named bind parameters: :name, @param (not preceded by identifier or ':').
        if ((c == ':' or c == '@') and i + 1 < raw_sql.len and (std.ascii.isAlphabetic(raw_sql[i + 1]) or raw_sql[i + 1] == '_')) {
            const prev_is_ident_or_colon = i > 0 and (isIdentChar(raw_sql[i - 1]) or raw_sql[i - 1] == ':');
            if (!prev_is_ident_or_colon) {
                i += 1;
                while (i < raw_sql.len and isIdentChar(raw_sql[i])) : (i += 1) {}
                try tokens.append(allocator, '?');
                continue;
            }
        }

        // Numeric literals outside identifiers: 123, 45.67, 0x1F
        if (std.ascii.isDigit(c)) {
            const prev_is_ident = i > 0 and isIdentChar(raw_sql[i - 1]);
            if (!prev_is_ident) {
                if (c == '0' and i + 1 < raw_sql.len and (raw_sql[i + 1] == 'x' or raw_sql[i + 1] == 'X')) {
                    i += 2;
                    while (i < raw_sql.len and isHexDigit(raw_sql[i])) : (i += 1) {}
                } else {
                    while (i < raw_sql.len and std.ascii.isDigit(raw_sql[i])) : (i += 1) {}
                    if (i + 1 < raw_sql.len and raw_sql[i] == '.' and std.ascii.isDigit(raw_sql[i + 1])) {
                        i += 1;
                        while (i < raw_sql.len and std.ascii.isDigit(raw_sql[i])) : (i += 1) {}
                    }
                    if (i < raw_sql.len and (raw_sql[i] == 'e' or raw_sql[i] == 'E')) {
                        var j = i + 1;
                        if (j < raw_sql.len and (raw_sql[j] == '+' or raw_sql[j] == '-')) j += 1;
                        if (j < raw_sql.len and std.ascii.isDigit(raw_sql[j])) {
                            i = j;
                            while (i < raw_sql.len and std.ascii.isDigit(raw_sql[i])) : (i += 1) {}
                        }
                    }
                }
                try tokens.append(allocator, '?');
                continue;
            }
        }

        try tokens.append(allocator, c);
        i += 1;
    }

    // Trim trailing space.
    while (tokens.items.len > 0 and tokens.items[tokens.items.len - 1] == ' ') {
        tokens.items.len -= 1;
    }

    // Second pass: collapse `IN (?, ?, ...)` -> `IN (?)`.
    var collapsed: std.ArrayListUnmanaged(u8) = .empty;
    errdefer collapsed.deinit(allocator);

    const s = tokens.items;
    var k: usize = 0;
    while (k < s.len) {
        // Check for word boundary + case-insensitive "IN" + optional space + "("
        const at_word_start = k == 0 or !isIdentChar(s[k - 1]);
        if (at_word_start and k + 2 <= s.len and
            (s[k] == 'I' or s[k] == 'i') and
            (s[k + 1] == 'N' or s[k + 1] == 'n'))
        {
            var p = k + 2;
            if (p < s.len and s[p] == ' ') p += 1;
            if (p < s.len and s[p] == '(') {
                var q = p + 1;
                var saw_qmark = false;
                var valid_in_list = true;
                while (q < s.len and s[q] != ')') {
                    const ch = s[q];
                    if (ch == '?') {
                        saw_qmark = true;
                    } else if (ch != ',' and ch != ' ') {
                        valid_in_list = false;
                        break;
                    }
                    q += 1;
                }
                if (valid_in_list and saw_qmark and q < s.len and s[q] == ')') {
                    try collapsed.appendSlice(allocator, s[k .. k + 2]);
                    try collapsed.appendSlice(allocator, " (?)");
                    k = q + 1;
                    continue;
                }
            }
        }
        try collapsed.append(allocator, s[k]);
        k += 1;
    }

    return collapsed.toOwnedSlice(allocator);
}

test "QueryFingerprinter normalizes literals, bind params, and IN lists" {
    const alloc = std.testing.allocator;

    const q1 = try fingerprint(alloc, "  SELECT * FROM nodes WHERE tenant_id = 42 AND name = 'secret''s' AND id IN (1, 2, 3, 4)  ");
    defer alloc.free(q1);
    try std.testing.expectEqualStrings("SELECT * FROM nodes WHERE tenant_id = ? AND name = ? AND id IN (?)", q1);

    const q2 = try fingerprint(alloc, "INSERT INTO items(a, b, c) VALUES ($1, :user_name, @token) -- hex 0x1F");
    defer alloc.free(q2);
    try std.testing.expectEqualStrings("INSERT INTO items(a, b, c) VALUES (?, ?, ?) -- hex ?", q2);

    const q3 = try fingerprint(alloc, "SELECT col1, col2 FROM t2 WHERE price >= 45.67 AND code = 'PII-123'");
    defer alloc.free(q3);
    try std.testing.expectEqualStrings("SELECT col1, col2 FROM t2 WHERE price >= ? AND code = ?", q3);
}
