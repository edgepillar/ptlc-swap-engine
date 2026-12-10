use super::*;
use crate::view::Selection;

#[test]
fn rejects_noncanonical_dumps_even_with_a_matching_selection_pin() {
    let anchor = MomentumId {
        height: 129,
        hash: [4; 32],
    };
    let selection = Selection {
        source_id: [3; 32],
        chain_id: 69,
        anchor,
        first_request_id: 1,
    };
    let view = View {
        selection,
        tip: anchor,
        tip_timestamp: Some(1),
        momentums: Vec::new(),
        producer_selection: Some([5; 32]),
    };
    let snapshot = |bytes: &[u8]| {
        verify_keys(
            &view,
            Snapshot {
                bytes,
                selection_digest: selection_digest(&view, &Sha256::digest(bytes).into()),
            },
            [b"key"],
        )
        .map(|checked| checked.values == [Some(b"selected".as_slice())])
    };
    let put = |key: &[u8], value: &[u8]| {
        [&[1, key.len() as u8][..], key, &[value.len() as u8], value].concat()
    };
    let frontier = put(&[0], &frontier_bytes(anchor));
    let index = put(
        &[&[1][..], anchor.hash.as_slice()].concat(),
        &anchor.height.to_be_bytes(),
    );
    let block = put(
        &[&[2][..], anchor.height.to_be_bytes().as_slice()].concat(),
        b"momentum",
    );
    let value = put(b"key", b"selected");
    let valid = [&frontier[..], &index, &block, &value].concat();
    assert_eq!(snapshot(&valid), Ok(true));

    for bytes in [
        [&valid[..], &value].concat(),
        [&frontier[..], &block, &index, &value].concat(),
        [&valid[..], b"\x00\x01z"].concat(),
        [&valid[..], b"\x01\x01z\x81\x00v"].concat(),
    ] {
        assert_eq!(snapshot(&bytes), Err(Error::Encoding));
    }
    let missing_index = [&frontier[..], &block, &value].concat();
    assert_eq!(snapshot(&missing_index), Err(Error::Frontier));
}
