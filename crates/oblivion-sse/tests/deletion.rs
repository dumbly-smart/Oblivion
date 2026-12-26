use oblivion_sse::{DeletableClient, Error, Limits, MAX_DOCUMENT_ID, SearchResponse, Server};

fn fixture() -> (DeletableClient, Server) {
    let client = DeletableClient::new(Limits::default()).unwrap();
    let server = Server::new(client.index_id(), Limits::default()).unwrap();
    (client, server)
}

fn add(client: &mut DeletableClient, server: &mut Server, keyword: &[u8], id: u64) {
    let request = client.prepare_add(keyword, id).unwrap();
    let ack = server.insert(request).unwrap();
    client.finish_update(ack).unwrap();
}

fn delete(client: &mut DeletableClient, server: &mut Server, keyword: &[u8], id: u64) {
    let request = client.prepare_delete(keyword, id).unwrap();
    let ack = server.insert(request).unwrap();
    client.finish_update(ack).unwrap();
}

fn search(client: &DeletableClient, server: &Server, keyword: &[u8]) -> Vec<u64> {
    let (snapshot, request) = client.prepare_search(keyword).unwrap();
    client
        .finish_search(&snapshot, server.search(&request).unwrap())
        .unwrap()
}

#[test]
fn add_delete_readd_and_double_delete_resolve_to_the_last_operation() {
    let (mut client, mut server) = fixture();
    add(&mut client, &mut server, b"alpha", 7);
    assert_eq!(search(&client, &server, b"alpha"), vec![7]);
    delete(&mut client, &mut server, b"alpha", 7);
    assert_eq!(search(&client, &server, b"alpha"), Vec::<u64>::new());
    add(&mut client, &mut server, b"alpha", 7);
    assert_eq!(search(&client, &server, b"alpha"), vec![7]);
    delete(&mut client, &mut server, b"alpha", 7);
    delete(&mut client, &mut server, b"alpha", 7);
    assert_eq!(search(&client, &server, b"alpha"), Vec::<u64>::new());
}

#[test]
fn deleting_an_absent_identifier_is_a_no_op() {
    let (mut client, mut server) = fixture();
    add(&mut client, &mut server, b"alpha", 1);
    delete(&mut client, &mut server, b"alpha", 99);
    assert_eq!(search(&client, &server, b"alpha"), vec![1]);
}

#[test]
fn identifier_at_or_above_2_pow_63_is_rejected_without_state_change() {
    let (mut client, mut server) = fixture();
    add(&mut client, &mut server, b"alpha", 3);
    let too_large = 1u64 << 63;
    assert_eq!(
        client.prepare_add(b"alpha", too_large).err(),
        Some(Error::IdOutOfRange)
    );
    assert_eq!(
        client.prepare_delete(b"alpha", too_large).err(),
        Some(Error::IdOutOfRange)
    );
    assert_eq!(
        client.prepare_add(b"alpha", u64::MAX).err(),
        Some(Error::IdOutOfRange)
    );
    // Client state is unchanged: the next valid operation still succeeds.
    add(&mut client, &mut server, b"alpha", MAX_DOCUMENT_ID);
    assert_eq!(search(&client, &server, b"alpha"), vec![3, MAX_DOCUMENT_ID]);
}

#[test]
fn add_and_delete_requests_have_equal_field_lengths() {
    let (mut client, _server) = fixture();
    let add = client.prepare_add(b"alpha", 5).unwrap();
    let ack = add.address;
    client.finish_update(ack).unwrap();
    let delete = client.prepare_delete(b"alpha", 5).unwrap();
    assert_eq!(add.ciphertext.len(), delete.ciphertext.len());
    assert_eq!(add.address.len(), delete.address.len());
    assert_eq!(add.version, delete.version);
    assert_eq!(add.index_id, delete.index_id);
}

#[test]
fn pending_retry_returns_identical_bytes() {
    let (mut client, _server) = fixture();
    let first = client.prepare_delete(b"alpha", 9).unwrap();
    let retry = client.retry_pending().unwrap();
    assert_eq!(first.address, retry.address);
    assert_eq!(first.ciphertext, retry.ciphertext);
    assert_eq!(first.version, retry.version);
    assert_eq!(first.index_id, retry.index_id);
}

#[test]
fn tampered_posting_is_rejected_and_keywords_are_independent() {
    let (mut client, mut server) = fixture();
    add(&mut client, &mut server, b"alpha", 1);
    add(&mut client, &mut server, b"beta", 2);
    delete(&mut client, &mut server, b"beta", 2);
    assert_eq!(search(&client, &server, b"alpha"), vec![1]);
    assert_eq!(search(&client, &server, b"beta"), Vec::<u64>::new());

    let (snapshot, request) = client.prepare_search(b"alpha").unwrap();
    let mut response: SearchResponse = server.search(&request).unwrap();
    let ciphertext = response.entries[0].ciphertext.as_mut().unwrap();
    ciphertext[0] ^= 1;
    assert_eq!(
        client.finish_search(&snapshot, response).err(),
        Some(Error::Authentication)
    );
}

#[test]
fn old_search_capability_does_not_evaluate_a_later_deletion() {
    let (mut client, mut server) = fixture();
    add(&mut client, &mut server, b"alpha", 1);
    let (snapshot, old_request) = client.prepare_search(b"alpha").unwrap();
    let old_response = server.search(&old_request).unwrap();
    let old_addresses: Vec<_> = old_response.entries.iter().map(|e| e.address).collect();

    delete(&mut client, &mut server, b"alpha", 1);
    // The later deletion's address is not reachable from the old capability.
    let later_request = client.prepare_search(b"alpha").unwrap().1;
    let later_addresses: Vec<_> = server
        .search(&later_request)
        .unwrap()
        .entries
        .iter()
        .map(|e| e.address)
        .collect();
    assert_eq!(later_addresses.len(), old_addresses.len() + 1);
    let new_address = later_addresses
        .iter()
        .find(|address| !old_addresses.contains(address))
        .copied()
        .unwrap();
    assert!(!old_addresses.contains(&new_address));
    assert_eq!(
        client.finish_search(&snapshot, old_response).unwrap(),
        vec![1]
    );
}
