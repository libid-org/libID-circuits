// Tests of lib.nr. Expected hashes are Python hashlib's, not this library's.

use crate::{
    BLINDER_LEN, block_node_halves, check_id, constrain_bearer, fixed_node_halves, fold_handle,
    hash_commit, MAX_BEARER_LEN, MAX_HANDLE_BEARER_LINK, MAX_ID_BEARER_LINK, MAX_TAG_LEN,
    node_halves, sha256_block, SHA256_BLOCK_MAX, sha256_bounded, table, tag_of,
};
use crate::testing::{blinder, padded};
use sha256::sha256_var;

// --- constrain_bearer -------------------------------------------------------

#[test(should_fail_with = "bearer must not be empty")]
fn an_empty_bearer_is_refused() {
    let bearer: [u8; MAX_BEARER_LEN] = [0; MAX_BEARER_LEN];
    constrain_bearer(bearer, 0);
}

#[test(should_fail_with = "bearer byte below printable ASCII")]
fn a_carriage_return_is_refused() {
    // REQ-COMMON-37: a CR would add a header line.
    let mut bearer: [u8; MAX_BEARER_LEN] = [0; MAX_BEARER_LEN];
    bearer[0] = 0x61;
    bearer[1] = 0x0d;
    bearer[2] = 0x61;
    constrain_bearer(bearer, 3);
}

#[test(should_fail_with = "bearer byte above printable ASCII")]
fn delete_is_refused() {
    let mut bearer: [u8; MAX_BEARER_LEN] = [0; MAX_BEARER_LEN];
    bearer[0] = 0x7f;
    constrain_bearer(bearer, 1);
}

#[test]
fn the_bytes_past_the_bearer_change_nothing() {
    // python3 -c "import hashlib; print(hashlib.sha256(b'a' + bytes(range(16))).hexdigest())"
    // The tail is not the bearer: its CR and 0xff are neither refused nor hashed.
    let mut bearer: [u8; MAX_BEARER_LEN] = [0xff; MAX_BEARER_LEN];
    bearer[0] = 0x61;
    bearer[1] = 0x0d;
    constrain_bearer(bearer, 1);
    let expected: [u8; 32] = [
        0xa6, 0x7c, 0x72, 0x8b, 0x8e, 0x81, 0xd6, 0x43, 0xdb, 0x8f, 0x83, 0x5a, 0x69, 0xc2, 0x85,
        0xc4, 0x39, 0x22, 0x4e, 0x93, 0x7b, 0x37, 0xd3, 0x20, 0x08, 0xf5, 0x76, 0x9b, 0x4f, 0x1a,
        0xac, 0x66,
    ];
    assert(hash_commit(bearer, 1, blinder(0)) == expected);
}

#[test(should_fail_with = "bearer too long")]
fn a_length_past_the_buffer_is_refused() {
    let bearer: [u8; MAX_BEARER_LEN] = [0x61; MAX_BEARER_LEN];
    constrain_bearer(bearer, MAX_BEARER_LEN + 1);
}

#[test]
fn the_shortest_and_longest_bearers_are_accepted() {
    let mut shortest: [u8; MAX_BEARER_LEN] = [0; MAX_BEARER_LEN];
    shortest[0] = 0x20; // the low edge of the permitted set
    constrain_bearer(shortest, 1);

    // 128 bytes, the whole buffer, at the high edge.
    let longest: [u8; MAX_BEARER_LEN] = [0x7e; MAX_BEARER_LEN];
    constrain_bearer(longest, MAX_BEARER_LEN);
}

#[test]
fn a_github_bearer_fits_the_cap() {
    // A `gho_` token is 40 bytes.
    let token: [u8; MAX_BEARER_LEN] = padded("gho_0123456789abcdefABCDEF0123456789abcd".as_bytes());
    constrain_bearer(token, 40);
}

// --- hash_commit ------------------------------------------------------------

#[test]
fn hash_commit_matches_an_independent_vector() {
    // python3 -c "import hashlib; print(hashlib.sha256(b'abcd' + b'\x42'*16).hexdigest())"
    let plaintext: [u8; 4] = [0x61, 0x62, 0x63, 0x64];
    let blinder: [u8; BLINDER_LEN] = [0x42; BLINDER_LEN];
    let expected: [u8; 32] = [
        0x00, 0x7d, 0x4d, 0x44, 0x55, 0xa6, 0x83, 0x32, 0x06, 0xac, 0x7c, 0x94, 0x59, 0xd5, 0x6b,
        0x96, 0x6d, 0x79, 0x72, 0x44, 0x47, 0x6b, 0xb3, 0xb5, 0x4e, 0xba, 0xcd, 0xef, 0x26, 0x7e,
        0xc1, 0x3d,
    ];
    assert(hash_commit(plaintext, 4, blinder) == expected);
}

#[test(should_fail_with = "committed value is empty")]
fn hash_commit_refuses_an_empty_value() {
    let plaintext: [u8; 4] = [0x61; 4];
    let _ = hash_commit(plaintext, 0, blinder(0));
}

#[test]
fn hash_commit_covers_the_shortest_and_longest_bearer() {
    // python3 -c "import hashlib; print(hashlib.sha256(b' ' + bytes(range(16))).hexdigest())"
    let mut shortest: [u8; MAX_BEARER_LEN] = [0; MAX_BEARER_LEN];
    shortest[0] = 0x20;
    let expected_shortest: [u8; 32] = [
        0x69, 0x32, 0x2d, 0x7a, 0x78, 0x71, 0x90, 0x8c, 0xe8, 0x91, 0x2c, 0x6f, 0x96, 0xe4, 0xa4,
        0xa3, 0x7d, 0x53, 0xdc, 0xc7, 0xd5, 0xd4, 0x3d, 0x5b, 0x5d, 0x28, 0xa1, 0x9e, 0x12, 0x73,
        0xf9, 0x48,
    ];
    assert(hash_commit(shortest, 1, blinder(0)) == expected_shortest);

    // python3 -c "import hashlib; print(hashlib.sha256(b'~'*128 + bytes(range(16))).hexdigest())"
    let longest: [u8; MAX_BEARER_LEN] = [0x7e; MAX_BEARER_LEN];
    let expected_longest: [u8; 32] = [
        0xb1, 0x04, 0xc2, 0x2e, 0xdf, 0xd0, 0xe8, 0xdc, 0x11, 0x2d, 0xd4, 0x87, 0x1a, 0xd4, 0xfc,
        0xc1, 0xcb, 0x37, 0xce, 0xc7, 0x2d, 0xd6, 0xf7, 0xa6, 0xd2, 0x56, 0x65, 0xb9, 0xfb, 0xe2,
        0x81, 0x3f,
    ];
    assert(hash_commit(longest, MAX_BEARER_LEN, blinder(0)) == expected_longest);
}

#[test]
fn independent_blinders_give_different_commitments() {
    // REQ-COMMON-44: nothing outside a proof links the two sessions.
    let bearer: [u8; MAX_BEARER_LEN] = [0x7e; MAX_BEARER_LEN];
    let other: [u8; BLINDER_LEN] = [0x42; BLINDER_LEN];
    let a = hash_commit(bearer, MAX_BEARER_LEN, blinder(0));
    let b = hash_commit(bearer, MAX_BEARER_LEN, other);
    assert(a != b);
}

// --- check_id ---------------------------------------------------------------

#[test]
fn the_bytes_past_the_id_change_nothing() {
    // A letter past the id is not checked, and the node is still
    // SHA256("libid.x.user-id" || "2244994945"), handles.json's vector.
    let mut id: [u8; table::MAX_ID_X] = padded("2244994945".as_bytes());
    id[10] = 0x61;
    id[19] = 0xff;
    check_id(id, 10, table::ID_DECIMAL_X);
    let (tag, tag_len) = tag_of(table::USER_ID_TAG_X);
    assert(
        node_halves(tag, tag_len, id, 10)
            == [0x68291869976ffad2abf3e933ec9ab262, 0x3395ff8b3b9242e655e1da3ef43d4f94],
    );
}

// --- fold_handle ------------------------------------------------------------

#[test]
fn the_bytes_past_the_handle_change_nothing() {
    // python3 -c "import hashlib; print(hashlib.sha256(b'libid.x.handle' + b'al_1').hexdigest())"
    // A quote past the handle is not checked; the folded handle is zero there.
    let mut handle: [u8; table::MAX_HANDLE_X] = padded("Al_1".as_bytes());
    handle[4] = 0x22;
    handle[38] = 0xff;
    let out = fold_handle(handle, 4);
    let expected: [u8; table::MAX_HANDLE_X] = padded("al_1".as_bytes());
    assert(out == expected);
    let (tag, tag_len) = tag_of(table::HANDLE_TAG_X);
    assert(
        node_halves(tag, tag_len, out, 4)
            == [0x7fd25f75b7b97e348f2fadca95dde204, 0x897ae05f053c911eff907d6931108b90],
    );
}

// --- Nodes ------------------------------------------------------------------

#[test]
fn fixed_node_halves_agrees_with_node_halves() {
    // The table's vectors check node_halves; oidc-google proves with fixed_node_halves.
    let sub: [u8; table::MAX_ID_GOOGLE] = padded("100000000000000000001".as_bytes());
    let (id_tag, id_tag_len) = tag_of(table::USER_ID_TAG_GOOGLE);
    assert(
        fixed_node_halves(table::USER_ID_TAG_GOOGLE, sub, 21)
            == node_halves(id_tag, id_tag_len, sub, 21),
    );
    let email: [u8; table::MAX_HANDLE_GOOGLE] = padded("fixture@example.com".as_bytes());
    let (handle_tag, handle_tag_len) = tag_of(table::HANDLE_TAG_GOOGLE);
    assert(
        fixed_node_halves(table::HANDLE_TAG_GOOGLE, email, 19)
            == node_halves(handle_tag, handle_tag_len, email, 19),
    );
}

#[test]
fn block_node_halves_agrees_with_fixed_node_halves() {
    // oidc-telegram proves with block_node_halves; at its shortest and longest values.
    let id: [u8; table::MAX_ID_TELEGRAM] = [0x39; table::MAX_ID_TELEGRAM];
    let handle: [u8; table::MAX_HANDLE_TELEGRAM] = [0x61; table::MAX_HANDLE_TELEGRAM];
    for len in [1, table::MAX_ID_TELEGRAM] {
        assert(
            block_node_halves(table::USER_ID_TAG_TELEGRAM, id, len)
                == fixed_node_halves(table::USER_ID_TAG_TELEGRAM, id, len),
        );
    }
    for len in [1, table::MAX_HANDLE_TELEGRAM] {
        assert(
            block_node_halves(table::HANDLE_TAG_TELEGRAM, handle, len)
                == fixed_node_halves(table::HANDLE_TAG_TELEGRAM, handle, len),
        );
    }
}

#[test(should_fail_with = "value longer than its buffer")]
fn block_node_halves_refuses_a_value_past_its_buffer() {
    let id: [u8; table::MAX_ID_TELEGRAM] = [0x39; table::MAX_ID_TELEGRAM];
    let _ = block_node_halves(table::USER_ID_TAG_TELEGRAM, id, table::MAX_ID_TELEGRAM + 1);
}

// --- sha256_block -----------------------------------------------------------

#[test]
fn sha256_block_matches_known_digests() {
    // python3 -c "import hashlib; print(hashlib.sha256(b'abc').hexdigest())"
    let abc: [u8; 3] = "abc".as_bytes();
    let expected: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    assert(sha256_block(abc, 3) == expected);
    // python3 -c "import hashlib; print(hashlib.sha256(b'').hexdigest())"
    let empty: [u8; 32] = [
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9,
        0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52,
        0xb8, 0x55,
    ];
    assert(sha256_block(abc, 0) == empty);
}

#[test]
fn sha256_block_agrees_with_sha256_var_at_every_length() {
    // Nonzero bytes past `len`, which neither hash reads.
    let mut msg: [u8; SHA256_BLOCK_MAX] = [0; SHA256_BLOCK_MAX];
    for i in 0..SHA256_BLOCK_MAX {
        msg[i] = 0xff - i as u8;
    }
    for len in 0..SHA256_BLOCK_MAX + 1 {
        assert(sha256_block(msg, len) == sha256_var(msg, len));
    }
}

#[test(should_fail_with = "message longer than its buffer")]
fn sha256_block_refuses_a_length_past_its_buffer() {
    let _ = sha256_block([0x61; 3], 4);
}

// --- sha256_bounded ---------------------------------------------------------

#[test]
fn sha256_bounded_matches_independent_vectors_across_block_boundaries() {
    // Expected digests from node:crypto over msg[0..len] where msg[i] = (i * 37 + 13) & 0xff.
    // Nonzero bytes past `len` verify the tail never leaks into any block.
    let mut msg: [u8; 144] = [0; 144];
    for i in 0..144 {
        msg[i] = ((i * 37 + 13) & 0xff) as u8;
    }
    let cases: [(u32, [u8; 32]); 12] = [
        (
            0,
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
                0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
                0x78, 0x52, 0xb8, 0x55,
            ],
        ),
        (
            1,
            [
                0x9d, 0x1e, 0x0e, 0x2d, 0x94, 0x59, 0xd0, 0x65, 0x23, 0xad, 0x13, 0xe2, 0x8a, 0x40,
                0x93, 0xc2, 0x31, 0x6b, 0xaa, 0xfe, 0x7a, 0xec, 0x5b, 0x25, 0xf3, 0x0e, 0xba, 0x2e,
                0x11, 0x35, 0x99, 0xc4,
            ],
        ),
        (
            55,
            [
                0xbf, 0x91, 0x4f, 0x01, 0x5c, 0xb7, 0x40, 0xa4, 0xf6, 0xe9, 0x6e, 0x8f, 0xa7, 0xf7,
                0x4f, 0x21, 0x76, 0x69, 0x0c, 0xbd, 0x8a, 0x68, 0x0c, 0x31, 0xed, 0xaa, 0xbe, 0x96,
                0x00, 0x10, 0xaa, 0xc2,
            ],
        ),
        (
            56,
            [
                0x00, 0xd0, 0xa2, 0x04, 0x68, 0xc6, 0x7a, 0xd0, 0x08, 0xbc, 0x2e, 0xed, 0xef, 0xc8,
                0x08, 0x07, 0x24, 0x4f, 0xe8, 0xac, 0x10, 0xcd, 0x8b, 0x80, 0xda, 0xf4, 0xa4, 0x13,
                0x15, 0x07, 0xc7, 0xb9,
            ],
        ),
        (
            63,
            [
                0x3c, 0x1b, 0x4a, 0x8e, 0x85, 0xb2, 0x8e, 0x59, 0xce, 0xbf, 0xd6, 0x8e, 0xbd, 0x45,
                0x2e, 0x36, 0x97, 0x62, 0x51, 0x11, 0x23, 0xdb, 0x8b, 0x33, 0xca, 0x25, 0xc2, 0xb4,
                0x8c, 0x87, 0xe4, 0xe7,
            ],
        ),
        (
            64,
            [
                0xb3, 0x78, 0x9b, 0xd6, 0x6f, 0x7c, 0x59, 0x09, 0x0e, 0xf9, 0x34, 0x64, 0x7f, 0xa6,
                0xfd, 0x1b, 0x0c, 0x55, 0x9d, 0x4b, 0x88, 0x3d, 0xf0, 0x98, 0x00, 0xc8, 0x8e, 0x54,
                0x3c, 0xc5, 0x38, 0xc0,
            ],
        ),
        (
            119,
            [
                0x9b, 0x09, 0x47, 0x33, 0xfd, 0x1c, 0xfb, 0xe3, 0x6f, 0xe4, 0x3c, 0x30, 0x30, 0x19,
                0xf3, 0xde, 0x53, 0xea, 0xd2, 0xbb, 0x54, 0xb6, 0x60, 0xcc, 0xec, 0x91, 0x04, 0x05,
                0x7f, 0xdd, 0x40, 0x31,
            ],
        ),
        (
            120,
            [
                0x8e, 0xde, 0x23, 0xdd, 0x14, 0x2b, 0x72, 0x17, 0xbc, 0xc4, 0x53, 0x86, 0x1b, 0xb9,
                0x91, 0x6c, 0x81, 0xeb, 0xce, 0x69, 0x99, 0x76, 0x63, 0xcc, 0x3f, 0x21, 0x2e, 0x4f,
                0xfb, 0x0a, 0xc0, 0x8c,
            ],
        ),
        (
            127,
            [
                0x99, 0xcb, 0xfc, 0x25, 0x5a, 0x55, 0x17, 0xb9, 0xc4, 0x93, 0xa8, 0xa2, 0xb2, 0x14,
                0xb7, 0xf2, 0x7b, 0xbf, 0x67, 0xd2, 0x6b, 0x9d, 0xf9, 0x46, 0xef, 0x19, 0xcf, 0x31,
                0xa1, 0x49, 0x09, 0x88,
            ],
        ),
        (
            128,
            [
                0x88, 0xd1, 0x3d, 0x4d, 0xad, 0xf6, 0xd9, 0x3e, 0xe6, 0x7d, 0xaf, 0x4d, 0xba, 0x4a,
                0x7d, 0xd9, 0xc9, 0x9f, 0xfd, 0xe5, 0x62, 0x9c, 0xc0, 0xb9, 0x86, 0xa4, 0x8d, 0xbf,
                0xb6, 0x41, 0xf5, 0x36,
            ],
        ),
        (
            143,
            [
                0xee, 0x62, 0xcb, 0xe4, 0x37, 0x5b, 0xe0, 0x37, 0x56, 0x05, 0xb1, 0xd2, 0x44, 0x71,
                0x34, 0x44, 0x05, 0x67, 0x0b, 0x0d, 0x23, 0x13, 0xb2, 0xde, 0x44, 0x4e, 0x1d, 0xa1,
                0xb0, 0xbe, 0x92, 0x1e,
            ],
        ),
        (
            144,
            [
                0xa3, 0xbe, 0x26, 0xf3, 0x92, 0x7a, 0xf8, 0xe1, 0x16, 0xb4, 0x56, 0x21, 0xf9, 0xfa,
                0x3b, 0x65, 0xb0, 0xd6, 0xb4, 0xd4, 0x53, 0x83, 0x06, 0xdf, 0x50, 0x1a, 0xab, 0x72,
                0x2c, 0x17, 0x76, 0xf7,
            ],
        ),
    ];
    for case in cases {
        assert(sha256_bounded(msg, case.0) == case.1);
    }
}

#[test]
fn sha256_bounded_agrees_with_sha256_var_at_every_length() {
    let mut msg144: [u8; 144] = [0; 144];
    for i in 0..144 {
        msg144[i] = 0xff - i as u8;
    }
    for len in 0..145 {
        assert(sha256_bounded(msg144, len) == sha256_var(msg144, len));
    }
    let mut msg70: [u8; 70] = [0; 70];
    for i in 0..70 {
        msg70[i] = 0xfe - i as u8;
    }
    for len in 0..71 {
        assert(sha256_bounded(msg70, len) == sha256_var(msg70, len));
    }
    let mut msg55: [u8; 55] = [0; 55];
    for i in 0..55 {
        msg55[i] = 0xfd - i as u8;
    }
    for len in 0..56 {
        assert(sha256_bounded(msg55, len) == sha256_var(msg55, len));
    }
    // Buffers ending where the padding and the bit length share the last block's final words.
    let mut msg56: [u8; 56] = [0; 56];
    for i in 0..56 {
        msg56[i] = 0xfc - i as u8;
    }
    for len in 0..57 {
        assert(sha256_bounded(msg56, len) == sha256_var(msg56, len));
    }
    let mut msg63: [u8; 63] = [0; 63];
    for i in 0..63 {
        msg63[i] = 0xfb - i as u8;
    }
    for len in 0..64 {
        assert(sha256_bounded(msg63, len) == sha256_var(msg63, len));
    }
}

#[test(should_fail_with = "message longer than its buffer")]
fn sha256_bounded_refuses_a_length_past_its_buffer() {
    let _ = sha256_bounded([0x61; 144], 145);
}

// --- Tags -------------------------------------------------------------------

#[test]
fn a_packed_tag_is_its_bytes_from_the_top() {
    // python3 -c "print(int.from_bytes(b'libid.x.handle'.ljust(31, b'\0'), 'big'))"
    let packed: Field = 191546819536254810227069963542963682822352149726751247095476095263271026688;
    let (tag, _) = tag_of(table::HANDLE_TAG_X);
    let bytes: [u8; MAX_TAG_LEN] = packed.to_be_bytes();
    assert(bytes == tag);
}

#[test(should_fail_with = "tag is empty")]
fn an_empty_tag_is_refused() {
    // An untagged node, SHA256(value), would be any platform's.
    let id: [u8; table::MAX_ID_X] = padded("2244994945".as_bytes());
    let _ = node_halves([0; MAX_TAG_LEN], 0, id, 10);
}

#[test(should_fail_with = "tag byte past its length")]
fn a_tag_with_bytes_past_its_length_is_refused() {
    // "libid.x.handle" with a 13-byte length: the Field and length disagree.
    let (tag, tag_len) = tag_of(table::HANDLE_TAG_X);
    let handle: [u8; table::MAX_HANDLE_X] = padded("al_1".as_bytes());
    let _ = node_halves(tag, tag_len - 1, handle, 4);
}

// --- The table's buffers ----------------------------------------------------

#[test]
fn github_s_buffers_are_bearer_link_s() {
    assert(table::MAX_HANDLE_GITHUB == MAX_HANDLE_BEARER_LINK);
    assert(table::MAX_ID_GITHUB == MAX_ID_BEARER_LINK);
    assert(table::ID_DECIMAL_X & table::ID_DECIMAL_GITHUB);
}
