// libID bearer-link circuit for X and GitHub: `identity_link` under the tags
// the verifier passes (REQ-PLAT-32, REQ-PLAT-52).
//
// Public inputs, in order (16 fields), each 32-byte value as [high, low] halves:
//   0-1    token_commitment
//   2-3    identity_commitment
//   4-5    id_commitment
//   6-7    handle_commitment
//   8-9    id_node
//   10-11  handle_node
//   12-13  id_tag, id_tag_len
//   14-15  handle_tag, handle_tag_len
// 0-7 come from the notary-signed records, 8-11 are the claimed nodes, and
// 12-15 name the platform. A tag is its bytes from the top of one Field.

use libid_identity::{
    BLINDER_LEN, identity_link, MAX_BEARER_LEN, MAX_HANDLE_BEARER_LINK, MAX_ID_BEARER_LINK,
};

fn main(
    // --- Private ---
    bearer: [u8; MAX_BEARER_LEN],
    bearer_len: u32,
    blinder_token: [u8; BLINDER_LEN],
    blinder_identity: [u8; BLINDER_LEN],
    id: [u8; MAX_ID_BEARER_LINK],
    id_len: u32,
    blinder_id: [u8; BLINDER_LEN],
    handle: [u8; MAX_HANDLE_BEARER_LINK],
    handle_len: u32,
    blinder_handle: [u8; BLINDER_LEN],
    // --- Public ---
    token_commitment: pub [Field; 2],
    identity_commitment: pub [Field; 2],
    id_commitment: pub [Field; 2],
    handle_commitment: pub [Field; 2],
    id_node: pub [Field; 2],
    handle_node: pub [Field; 2],
    id_tag: pub Field,
    id_tag_len: pub u32,
    handle_tag: pub Field,
    handle_tag_len: pub u32,
) {
    identity_link(
        bearer,
        bearer_len,
        blinder_token,
        blinder_identity,
        id,
        id_len,
        blinder_id,
        handle,
        handle_len,
        blinder_handle,
        token_commitment,
        identity_commitment,
        id_commitment,
        handle_commitment,
        id_node,
        handle_node,
        id_tag,
        id_tag_len,
        handle_tag,
        handle_tag_len,
    );
}

// --- Tests ----------------------------------------------------------------

use libid_identity::{table, testing::{blinder, packed_tag, padded}};

// Expected values are Python hashlib's over: blinders bytes(0..16) to
// (48..64); X: bearer "tok-123", id "2244994945", handle "Al_1" (node of
// "al_1"); GitHub: bearer "gho_tok", id "583231", login "Octo-Cat" (node of
// "octo-cat"). The tags are the table's, so a changed tag fails the nodes.

struct Case {
    bearer: [u8; MAX_BEARER_LEN],
    bearer_len: u32,
    id: [u8; MAX_ID_BEARER_LINK],
    id_len: u32,
    handle: [u8; MAX_HANDLE_BEARER_LINK],
    handle_len: u32,
    token_commitment: [Field; 2],
    identity_commitment: [Field; 2],
    id_commitment: [Field; 2],
    handle_commitment: [Field; 2],
    id_node: [Field; 2],
    handle_node: [Field; 2],
    id_tag: Field,
    id_tag_len: u32,
    handle_tag: Field,
    handle_tag_len: u32,
}

impl Case {
    fn x() -> Self {
        Self {
            bearer: padded("tok-123".as_bytes()),
            bearer_len: 7,
            id: padded("2244994945".as_bytes()),
            id_len: 10,
            handle: padded("Al_1".as_bytes()),
            handle_len: 4,
            token_commitment: [
                18294625605588383709122521013680778578,
                11021532101111187078447128780644344573,
            ],
            identity_commitment: [
                205943490313409956820245415027323409866,
                63921501292160984142515395269079078953,
            ],
            id_commitment: [
                180882572271038392724240957031789911607,
                54180230646233245715970256313862784354,
            ],
            handle_commitment: [
                198322726903418736804699640699405223113,
                241770853389097985508516863549713034451,
            ],
            id_node: [
                138453090876486342079439112189991629410,
                68569463062552354167696804669992816532,
            ],
            handle_node: [
                169904273960443994800052718057341968900,
                182742246427322026301030621552550382480,
            ],
            id_tag: packed_tag(table::USER_ID_TAG_X),
            id_tag_len: table::USER_ID_TAG_X.len(),
            handle_tag: packed_tag(table::HANDLE_TAG_X),
            handle_tag_len: table::HANDLE_TAG_X.len(),
        }
    }

    fn github() -> Self {
        Self {
            bearer: padded("gho_tok".as_bytes()),
            bearer_len: 7,
            id: padded("583231".as_bytes()),
            id_len: 6,
            handle: padded("Octo-Cat".as_bytes()),
            handle_len: 8,
            token_commitment: [
                275583055863835631426238934984850973233,
                194675279290012306279782582067549509125,
            ],
            identity_commitment: [
                179910025963072684256461617793699529361,
                202401364762220735308855968515813148437,
            ],
            id_commitment: [
                236842316908673321235639020295625166279,
                56934867329343602065661787444362119410,
            ],
            handle_commitment: [
                120995736630130927221836013721711599969,
                82415666527885809701827448153484464537,
            ],
            id_node: [
                94837356826185273297015099372743338583,
                77876476914942338291790918663550801991,
            ],
            handle_node: [
                79778013590199783157327299585846572160,
                144831525398659596121816034652479840622,
            ],
            id_tag: packed_tag(table::USER_ID_TAG_GITHUB),
            id_tag_len: table::USER_ID_TAG_GITHUB.len(),
            handle_tag: packed_tag(table::HANDLE_TAG_GITHUB),
            handle_tag_len: table::HANDLE_TAG_GITHUB.len(),
        }
    }

    fn run(self) {
        main(
            self.bearer,
            self.bearer_len,
            blinder(0),
            blinder(16),
            self.id,
            self.id_len,
            blinder(32),
            self.handle,
            self.handle_len,
            blinder(48),
            self.token_commitment,
            self.identity_commitment,
            self.id_commitment,
            self.handle_commitment,
            self.id_node,
            self.handle_node,
            self.id_tag,
            self.id_tag_len,
            self.handle_tag,
            self.handle_tag_len,
        );
    }
}

#[test]
fn an_x_handle_proves_its_folded_node() {
    Case::x().run();
}

#[test]
fn a_github_login_proves_its_folded_node() {
    Case::github().run();
}

#[test]
fn a_login_outside_github_s_format_proves() {
    // "Octo--Cat-": the platform's format is the platform's to keep.
    let mut c = Case::github();
    c.handle = padded("Octo--Cat-".as_bytes());
    c.handle_len = 10;
    c.handle_commitment =
        [58081046720187252107041816619799824658, 330150028494759561900771335358262296315];
    c.handle_node =
        [111837190478384659515512478441602654172, 284058410769708376762635998426047724677];
    c.run();
}

#[test(should_fail_with = "handle node mismatch")]
fn the_node_of_the_unfolded_handle_is_refused() {
    // SHA256("libid.x.handle" || "Al_1"): the bytes as sent, not folded.
    let mut c = Case::x();
    c.handle_node =
        [267300311448676971478191245684082975980, 285947479440947337369846851958243551472];
    c.run();
}

#[test(should_fail_with = "id node mismatch")]
fn another_platform_s_tags_are_refused() {
    let mut c = Case::x();
    c.id_tag = packed_tag(table::USER_ID_TAG_GITHUB);
    c.id_tag_len = table::USER_ID_TAG_GITHUB.len();
    c.handle_tag = packed_tag(table::HANDLE_TAG_GITHUB);
    c.handle_tag_len = table::HANDLE_TAG_GITHUB.len();
    c.run();
}

#[test(should_fail_with = "id node mismatch")]
fn the_handle_tag_in_the_id_position_is_refused() {
    let mut c = Case::x();
    c.id_tag = packed_tag(table::HANDLE_TAG_X);
    c.id_tag_len = table::HANDLE_TAG_X.len();
    c.run();
}

#[test(should_fail_with = "tag byte past its length")]
fn a_tag_one_byte_short_is_refused() {
    let mut c = Case::x();
    c.handle_tag_len = table::HANDLE_TAG_X.len() - 1;
    c.run();
}

#[test(should_fail_with = "tag is empty")]
fn an_empty_tag_is_refused() {
    let mut c = Case::x();
    c.id_tag = 0;
    c.id_tag_len = 0;
    c.run();
}

#[test(should_fail_with = "handle byte not allowed")]
fn a_handle_running_past_its_closing_quote_is_refused() {
    // `Al_1","name":"x`: a commitment stretched to a later quote.
    let mut c = Case::x();
    c.handle = padded("Al_1\",\"n".as_bytes());
    c.handle_len = 8;
    c.run();
}

#[test(should_fail_with = "id byte not allowed")]
fn an_id_running_past_its_digits_is_refused() {
    // `583231, "login"`: a JSON integer stretched past its terminator.
    let mut c = Case::github();
    c.id = padded("583231,".as_bytes());
    c.id_len = 7;
    c.run();
}

#[test(should_fail_with = "id byte not allowed")]
fn an_id_with_its_leading_whitespace_is_refused() {
    // `"id": 583231`: the space belongs to the JSON, not the id.
    let mut c = Case::github();
    c.id = padded(" 583231".as_bytes());
    c.id_len = 7;
    c.run();
}

#[test(should_fail_with = "id commitment mismatch")]
fn swapped_value_commitments_are_refused() {
    let mut c = Case::x();
    let id_commitment = c.id_commitment;
    c.id_commitment = c.handle_commitment;
    c.handle_commitment = id_commitment;
    c.run();
}

#[test(should_fail_with = "handle commitment mismatch")]
fn a_handle_other_than_the_committed_one_is_refused() {
    // "al_1" folds to the same node, but it is not the value X committed.
    let mut c = Case::x();
    c.handle[0] = 0x61;
    c.run();
}

#[test(should_fail_with = "token bearer commitment mismatch")]
fn the_identity_session_s_commitment_as_the_token_s_is_refused() {
    let mut c = Case::x();
    c.token_commitment = c.identity_commitment;
    c.run();
}

#[test(should_fail_with = "identity bearer commitment mismatch")]
fn another_session_s_bearer_commitment_is_refused() {
    let mut c = Case::x();
    c.identity_commitment = c.token_commitment;
    c.run();
}

#[test(should_fail_with = "id node mismatch")]
fn the_handle_node_in_the_id_position_is_refused() {
    let mut c = Case::x();
    c.id_node = c.handle_node;
    c.run();
}

#[test(should_fail_with = "id node mismatch")]
fn an_id_node_off_in_its_low_half_is_refused() {
    let mut c = Case::x();
    c.id_node[1] += 1;
    c.run();
}

#[test(should_fail_with = "handle node mismatch")]
fn a_handle_node_off_in_its_low_half_is_refused() {
    let mut c = Case::x();
    c.handle_node[1] += 1;
    c.run();
}

// --- Bearer block-boundary tests ------------------------------------------
// Independent SHA-256 vectors from node:crypto over `bearer_of_len(len) || blinder(0|16)`,
// where `bearer_of_len(len)` fills `0..len` with printable ASCII `0x20 + (i % 95)` and zero tail.

fn bearer_of_len(len: u32) -> [u8; MAX_BEARER_LEN] {
    let mut out: [u8; MAX_BEARER_LEN] = [0; MAX_BEARER_LEN];
    for i in 0..MAX_BEARER_LEN {
        if i < len {
            out[i] = 0x20 + (i % 95) as u8;
        }
    }
    out
}

fn check_bearer_case(len: u32, token_commitment: [Field; 2], identity_commitment: [Field; 2]) {
    let mut c = Case::x();
    c.bearer = bearer_of_len(len);
    c.bearer_len = len;
    c.token_commitment = token_commitment;
    c.identity_commitment = identity_commitment;
    c.run();
}

#[test]
fn bearer_lengths_across_sha256_block_boundaries_prove() {
    // 1-block openings (len <= 39 -> total <= 55): len 1 and 39.
    check_bearer_case(
        1,
        [139829476811886391517998319622737405091, 166588938075066907627667122965122906440],
        [205844525934495952356063870923005576005, 82873405658855360721191079346138943638],
    );
    check_bearer_case(
        39,
        [36461563693190279903588687521059001376, 205100396987368655232737570761289880850],
        [284863697217185884894082346643700678338, 278899254191692768058522505397116834819],
    );
    // 2-block openings (40 <= len <= 103 -> 56 <= total <= 119), including 63/64 wrap (47/48).
    check_bearer_case(
        40,
        [202698787372357223340701550946757171344, 314542215163503014657647135140341476747],
        [290068851760188859838397887476442672418, 128022148985702508096869097024657096864],
    );
    check_bearer_case(
        47,
        [178885061826683643572293402637304168059, 128784122610660313997915328170864791813],
        [42082037304076807834289592868345459513, 168110077671627460294214370704205334506],
    );
    check_bearer_case(
        48,
        [26329263842360831933181520621646299798, 156365620121215545642977864943064288054],
        [116031475716456398249870294848605609274, 65421402589489088153868626080677970082],
    );
    check_bearer_case(
        103,
        [256215526353630597045038075742748999624, 120157880577843933709672265046812156372],
        [319427270630619039087596173226449054915, 302997620501333208189326882150830915173],
    );
    // 3-block openings (104 <= len <= 128 -> 120 <= total <= 144), including 127/128 wrap (111/112).
    check_bearer_case(
        104,
        [240993950954542922434479646539252963408, 48693548113178717278263881559193390267],
        [271162736951403739205324238924577573228, 82541127009679976570506582796224135901],
    );
    check_bearer_case(
        111,
        [112780052883396084543089561990110856505, 83026566757555543868913343338551095487],
        [152067936664549912526952006953560868608, 314728233955350037640560588970286993081],
    );
    check_bearer_case(
        112,
        [50555098337836056253252085945996158309, 323879125515509147358000268992745009199],
        [315428162504349585943585641659587056704, 190513077703284934708612906579030583748],
    );
    check_bearer_case(
        127,
        [238717754526095648282181215263693758833, 77934980311978156139873777097026800251],
        [18026448022650049772602149609063414603, 210847999503898308316891993730539111151],
    );
    check_bearer_case(
        128,
        [105146392403882604571739121221861523394, 68862183429361005707380515198737332786],
        [254929707002994020503985884147743896676, 163874233338721464589157769137550330789],
    );
}

#[test]
fn non_zero_bearer_tail_at_block_boundaries_changes_nothing() {
    // The bearer tail past `bearer_len` is unread; dirty tail bytes must not leak into SHA-256.
    let mut c39 = Case::x();
    c39.bearer = bearer_of_len(39);
    for i in 39..MAX_BEARER_LEN {
        c39.bearer[i] = 0xff;
    }
    c39.bearer_len = 39;
    c39.token_commitment =
        [36461563693190279903588687521059001376, 205100396987368655232737570761289880850];
    c39.identity_commitment =
        [284863697217185884894082346643700678338, 278899254191692768058522505397116834819];
    c39.run();

    let mut c103 = Case::x();
    c103.bearer = bearer_of_len(103);
    for i in 103..MAX_BEARER_LEN {
        c103.bearer[i] = 0xff;
    }
    c103.bearer_len = 103;
    c103.token_commitment =
        [256215526353630597045038075742748999624, 120157880577843933709672265046812156372];
    c103.identity_commitment =
        [319427270630619039087596173226449054915, 302997620501333208189326882150830915173];
    c103.run();
}

#[test(should_fail_with = "token bearer commitment mismatch")]
fn a_wrong_token_commitment_at_three_blocks_is_refused() {
    let mut c = Case::x();
    c.bearer = bearer_of_len(128);
    c.bearer_len = 128;
    c.token_commitment =
        [105146392403882604571739121221861523394, 68862183429361005707380515198737332787];
    c.identity_commitment =
        [254929707002994020503985884147743896676, 163874233338721464589157769137550330789];
    c.run();
}

#[test(should_fail_with = "identity bearer commitment mismatch")]
fn a_wrong_identity_commitment_at_two_blocks_is_refused() {
    let mut c = Case::x();
    c.bearer = bearer_of_len(40);
    c.bearer_len = 40;
    c.token_commitment =
        [202698787372357223340701550946757171344, 314542215163503014657647135140341476747];
    c.identity_commitment =
        [290068851760188859838397887476442672419, 128022148985702508096869097024657096864];
    c.run();
}

#[test(should_fail_with = "token bearer commitment mismatch")]
fn a_wrong_bearer_length_crossing_block_boundary_is_refused() {
    // Commitments for len 39 (1 block) with witness bearer_len 40 (2 blocks).
    let mut c = Case::x();
    c.bearer = bearer_of_len(40);
    c.bearer_len = 40;
    c.token_commitment =
        [36461563693190279903588687521059001376, 205100396987368655232737570761289880850];
    c.identity_commitment =
        [284863697217185884894082346643700678338, 278899254191692768058522505397116834819];
    c.run();
}

#[test(should_fail_with = "token bearer commitment mismatch")]
fn a_wrong_bearer_length_crossing_third_block_boundary_is_refused() {
    // Commitments for len 103 (2 blocks) with witness bearer_len 104 (3 blocks).
    let mut c = Case::x();
    c.bearer = bearer_of_len(104);
    c.bearer_len = 104;
    c.token_commitment =
        [256215526353630597045038075742748999624, 120157880577843933709672265046812156372];
    c.identity_commitment =
        [319427270630619039087596173226449054915, 302997620501333208189326882150830915173];
    c.run();
}

#[test(should_fail_with = "bearer must not be empty")]
fn an_empty_bearer_is_refused() {
    let mut c = Case::x();
    c.bearer_len = 0;
    c.run();
}

#[test(should_fail_with = "bearer too long")]
fn a_bearer_longer_than_its_buffer_is_refused() {
    let mut c = Case::x();
    c.bearer = bearer_of_len(MAX_BEARER_LEN);
    c.bearer_len = MAX_BEARER_LEN + 1;
    c.run();
}

#[test(should_fail_with = "tag byte past its length")]
fn a_non_zero_byte_past_the_id_tag_is_refused() {
    let mut c = Case::x();
    // Flip the lowest byte of the 31-byte packed tag field (past id_tag_len = 15).
    c.id_tag += 1;
    c.run();
}
