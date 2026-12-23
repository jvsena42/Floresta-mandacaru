// SPDX-License-Identifier: MIT OR Apache-2.0

//! Tests for requests made through the node handle that a peer has to answer.

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;
    use std::time::Instant;

    use bitcoin::Network;
    use bitcoin::bip158::BlockFilter;
    use bitcoin::p2p::ServiceFlags;
    use floresta_chain::ChainState;
    use floresta_chain::FlatChainStore;
    use floresta_chain::pruned_utreexo::BlockchainInterface;
    use tokio::sync::mpsc::UnboundedReceiver;
    use tokio::sync::mpsc::unbounded_channel;
    use tokio::sync::oneshot;
    use tokio::sync::oneshot::error::TryRecvError;

    use crate::node::NodeRequest;
    use crate::node::UtreexoNode;
    use crate::node::running_ctx::RunningNode;
    use crate::node_context::NodeContext;
    use crate::node_handle::NodeResponse;
    use crate::node_handle::UserRequest;
    use crate::p2p_wire::peer::PeerMessages;
    use crate::p2p_wire::tests::utils::PeerData;
    use crate::p2p_wire::tests::utils::SetupNodeArgs;
    use crate::p2p_wire::tests::utils::setup_node;
    use crate::p2p_wire::tests::utils::signet_blocks;

    type TestNode = UtreexoNode<Arc<ChainState<FlatChainStore>>, RunningNode>;

    /// Creates a node with `peers` ready peers that serve filters, and what it sends to each.
    fn node_with_peers(peers: usize) -> (TestNode, Vec<UnboundedReceiver<NodeRequest>>) {
        let peer = PeerData::new(Vec::new(), signet_blocks(), HashMap::new());
        let args = SetupNodeArgs::new(
            vec![peer; peers],
            false,
            Network::Signet,
            format!("./tmp-db/{}.user_requests", rand::random::<u32>()),
            9,
        );
        let mut node = setup_node::<RunningNode>(args);
        node.inflight.clear();

        let messages = (0..peers as u32)
            .map(|id| {
                let (sender, receiver) = unbounded_channel();
                let peer = node.peers.get_mut(&id).unwrap();
                peer.message_times.add(1.0);
                peer.services |= ServiceFlags::COMPACT_FILTERS;
                peer.channel = sender;
                receiver
            })
            .collect();

        (node, messages)
    }

    async fn request(
        node: &mut TestNode,
        request: &UserRequest,
    ) -> oneshot::Receiver<NodeResponse> {
        let (responder, reply) = oneshot::channel();
        node.perform_user_request(request.clone(), responder).await;
        reply
    }

    #[tokio::test]
    async fn test_request_moves_to_another_peer_when_the_first_leaves() {
        let (mut node, mut messages) = node_with_peers(2);
        let hash = node.chain.get_block_hash(1).unwrap();
        let user_request = UserRequest::Block(hash);

        let mut reply = request(&mut node, &user_request).await;
        let first = node.inflight_user_requests[&user_request].peer;
        let second = 1 - first;

        node.handle_disconnection(first, first as usize).unwrap();
        assert_eq!(reply.try_recv().unwrap_err(), TryRecvError::Empty);
        assert_eq!(node.inflight_user_requests[&user_request].peer, second);
        assert!(matches!(
            messages[second as usize].try_recv().unwrap(),
            NodeRequest::GetBlock(blocks, _) if blocks == [hash]
        ));

        let block = signet_blocks().remove(&hash).unwrap();
        assert!(node.check_is_user_block_and_reply(block).unwrap().is_none());
        assert!(matches!(
            reply.try_recv().unwrap(),
            NodeResponse::Block(Some(block)) if block.block_hash() == hash
        ));
    }

    #[tokio::test]
    async fn test_request_fails_right_away_without_another_peer() {
        let (mut node, _messages) = node_with_peers(1);
        let user_request = UserRequest::Block(node.chain.get_block_hash(1).unwrap());

        let mut reply = request(&mut node, &user_request).await;
        node.handle_disconnection(0, 0).unwrap();

        assert_eq!(reply.try_recv().unwrap_err(), TryRecvError::Closed);
        assert!(node.inflight_user_requests.is_empty());
    }

    #[tokio::test]
    async fn test_request_skips_a_peer_that_is_already_gone() {
        let (mut node, mut messages) = node_with_peers(3);
        let user_request = UserRequest::Block(node.chain.get_block_hash(1).unwrap());

        let mut reply = request(&mut node, &user_request).await;
        let first = node.inflight_user_requests[&user_request].peer;
        let gone = (first + 1) % 3;
        let alive = (first + 2) % 3;

        // Both leave at once, but we only know about the first
        messages[gone as usize].close();
        node.handle_disconnection(first, first as usize).unwrap();

        assert_eq!(reply.try_recv().unwrap_err(), TryRecvError::Empty);
        assert_eq!(node.inflight_user_requests[&user_request].peer, alive);
    }

    #[tokio::test]
    async fn test_an_abandoned_request_is_not_moved() {
        let (mut node, mut messages) = node_with_peers(2);
        let user_request = UserRequest::Block(node.chain.get_block_hash(1).unwrap());

        drop(request(&mut node, &user_request).await);
        let first = node.inflight_user_requests[&user_request].peer;
        node.handle_disconnection(first, first as usize).unwrap();

        assert!(node.inflight_user_requests.is_empty());
        assert!(messages[1 - first as usize].try_recv().is_err());
    }

    #[tokio::test]
    async fn test_a_moved_request_gets_a_full_timeout() {
        let (mut node, _messages) = node_with_peers(2);
        let user_request = UserRequest::Block(node.chain.get_block_hash(1).unwrap());
        let almost_expired = Instant::now() - Duration::from_secs(RunningNode::REQUEST_TIMEOUT - 1);
        let expired = Instant::now() - Duration::from_secs(RunningNode::REQUEST_TIMEOUT + 1);

        let mut reply = request(&mut node, &user_request).await;
        let inflight = node.inflight_user_requests.get_mut(&user_request).unwrap();
        inflight.sent_at = almost_expired;
        let first = inflight.peer;
        let second = 1 - first;

        node.handle_disconnection(first, first as usize).unwrap();
        let inflight = node.inflight_user_requests.get_mut(&user_request).unwrap();
        assert!(inflight.sent_at > almost_expired);

        // If the new peer doesn't answer either, it is the one to blame
        inflight.sent_at = expired;
        node.check_for_timeout().unwrap();
        assert_eq!(reply.try_recv().unwrap_err(), TryRecvError::Closed);
        assert_eq!(node.peers[&second].banscore, 1);
    }

    #[tokio::test]
    async fn test_request_that_makes_peers_leave_is_given_up_on() {
        let retries = TestNode::MAX_USER_REQUEST_RETRIES as usize;
        let (mut node, _messages) = node_with_peers(retries + 2);
        let user_request = UserRequest::Block(node.chain.get_block_hash(1).unwrap());

        let mut reply = request(&mut node, &user_request).await;
        for _ in 0..=retries {
            assert_eq!(reply.try_recv().unwrap_err(), TryRecvError::Empty);
            let peer = node.inflight_user_requests[&user_request].peer;
            node.handle_disconnection(peer, peer as usize).unwrap();
        }

        assert_eq!(reply.try_recv().unwrap_err(), TryRecvError::Closed);
        assert_eq!(node.peers.len(), 1);
    }

    #[tokio::test]
    async fn test_a_filter_batch_starts_over_on_the_new_peer() {
        let (mut node, _messages) = node_with_peers(2);
        let block_hashes: Vec<_> = (1..=2)
            .map(|height| node.chain.get_block_hash(height).unwrap())
            .collect();
        let user_request = UserRequest::GetCFilters {
            start_height: 1,
            block_hashes: block_hashes.clone(),
        };
        let filter = |content: u8| BlockFilter::new(&[content]);

        let mut reply = request(&mut node, &user_request).await;
        let first = node.inflight_user_requests[&user_request].peer;
        let message = PeerMessages::BlockFilter((block_hashes[0], filter(1)));
        node.handle_peer_msg_common(message, first).unwrap();

        node.handle_disconnection(first, first as usize).unwrap();
        for (hash, content) in block_hashes.iter().zip([2, 3]) {
            let message = PeerMessages::BlockFilter((*hash, filter(content)));
            node.handle_peer_msg_common(message, 1 - first).unwrap();
        }

        let NodeResponse::CFilters(filters) = reply.try_recv().unwrap() else {
            panic!("expected the filters");
        };
        let contents: Vec<_> = filters.into_iter().map(|filter| filter.content).collect();
        assert_eq!(contents, [vec![2], vec![3]]);
        assert!(node.inflight_filter_batches.is_empty());
    }

    #[tokio::test]
    async fn test_an_abandoned_request_is_taken_over() {
        let (mut node, _messages) = node_with_peers(1);
        let hash = node.chain.get_block_hash(1).unwrap();
        let user_request = UserRequest::Block(hash);

        // The first caller gives up before the reply arrives
        drop(request(&mut node, &user_request).await);
        let mut second = request(&mut node, &user_request).await;
        assert_eq!(second.try_recv().unwrap_err(), TryRecvError::Empty);

        // While the second is waiting, a third can't take its place
        let mut third = request(&mut node, &user_request).await;
        assert_eq!(third.try_recv().unwrap_err(), TryRecvError::Closed);

        let block = signet_blocks().remove(&hash).unwrap();
        node.check_is_user_block_and_reply(block).unwrap();
        assert!(matches!(
            second.try_recv().unwrap(),
            NodeResponse::Block(Some(_))
        ));
    }

    #[tokio::test]
    async fn test_an_unanswered_request_fails_once_it_times_out() {
        let (mut node, _messages) = node_with_peers(1);
        let user_request = UserRequest::Block(node.chain.get_block_hash(1).unwrap());

        let mut reply = request(&mut node, &user_request).await;
        node.check_for_timeout().unwrap();
        assert_eq!(reply.try_recv().unwrap_err(), TryRecvError::Empty);

        node.inflight_user_requests
            .get_mut(&user_request)
            .unwrap()
            .sent_at = Instant::now() - Duration::from_secs(RunningNode::REQUEST_TIMEOUT + 1);
        node.check_for_timeout().unwrap();
        assert_eq!(reply.try_recv().unwrap_err(), TryRecvError::Closed);
        assert!(node.inflight_user_requests.is_empty());
    }
}
