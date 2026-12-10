pub fn fixed_recipient_proxy_data(
    original: &[u8],
    entry: &[u8; 32],
    recipient: &[u8; 20],
) -> Vec<u8> {
    let mut direct_selector_and_entry = vec![0xd3, 0x37, 0x91, 0xd3];
    direct_selector_and_entry.extend_from_slice(entry);
    let start = original
        .windows(direct_selector_and_entry.len())
        .position(|window| window == direct_selector_and_entry)
        .unwrap();
    let direct = &original[start..start + 164];
    let abi_word = |value: u8| {
        let mut word = [0; 32];
        word[31] = value;
        word
    };
    assert_eq!(direct[36..68], abi_word(64));
    assert_eq!(direct[68..100], abi_word(64));

    let mut proxy = vec![0x8b, 0xff, 0xc2, 0x16];
    proxy.extend_from_slice(entry);
    proxy.extend_from_slice(&[0; 12]);
    proxy.extend_from_slice(recipient);
    proxy.extend_from_slice(&abi_word(96));
    proxy.extend_from_slice(&abi_word(64));
    proxy.extend_from_slice(&direct[100..]);
    proxy
}
