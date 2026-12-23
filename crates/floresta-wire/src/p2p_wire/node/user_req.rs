// SPDX-License-Identifier: MIT OR Apache-2.0

use std::time::Instant;

use bitcoin::Block;
use bitcoin::p2p::ServiceFlags;
use floresta_chain::ChainBackend;
use floresta_common::try_and_log;
use tokio::sync::oneshot;
use tracing::debug;
use tracing::info;
use tracing::warn;

use super::InflightUserRequest;
use super::NodeRequest;
use super::UtreexoNode;
use crate::block_proof::Bitmap;
use crate::node::WitnessMode;
use crate::node::running_ctx::RunningNode;
use crate::node_context::NodeContext;
use crate::node_handle::NodeHandle;
use crate::node_handle::NodeResponse;
use crate::node_handle::UserRequest;
use crate::p2p_wire::error::WireError;

impl<T, Chain> UtreexoNode<Chain, T>
where
    T: 'static + Default + NodeContext,
    Chain: ChainBackend + 'static,
    WireError: From<Chain::Error>,
{
    /// Returns a handle to the node interface that we can use to request data from our
    /// node. This struct is thread safe, so we can use it from multiple threads and have
    /// multiple handles. It also doesn't require a mutable reference to the node, or any
    /// synchronization mechanism.
    pub fn get_handle(&self) -> NodeHandle {
        NodeHandle::new(self.common.node_tx.clone())
    }

    /// Handles getpeerinfo requests, returning a list of all connected peers and some useful
    /// information about it.
    fn handle_get_peer_info(&self, responder: oneshot::Sender<NodeResponse>) {
        let mut peers = Vec::new();
        for peer in self.peer_ids.iter() {
            peers.push(self.get_peer_info(peer));
        }

        let peers = peers.into_iter().flatten().collect();
        let _ = responder.send(NodeResponse::GetPeerInfo(peers));
    }

    /// Actually perform the user request
    ///
    /// These are requests made by some consumer of `floresta-wire` using the [`NodeHandle`], and may
    /// be a mempool transaction, a block, or a connection request.
    pub(crate) async fn perform_user_request(
        &mut self,
        user_req: UserRequest,
        responder: oneshot::Sender<NodeResponse>,
    ) {
        // Needs neither a peer nor an inflight slot, and dropping it while we are busy would let
        // the peer keep serving us bad filters.
        if let UserRequest::ReportInvalidFilterData { kind, stop_hash } = user_req {
            try_and_log!(self.punish_filter_server(kind, stop_hash));
            return;
        }

        // Requests are tracked by value. If nobody waits for the identical one in flight anymore,
        // its reply is as good for the newcomer, which would otherwise fail until it times out.
        // With a live caller, taking it over would orphan that caller, so fail the newcomer.
        if let Some(inflight) = self.inflight_user_requests.get_mut(&user_req) {
            if inflight.responder.is_closed() {
                debug!("Taking over the abandoned user request {user_req:?}");
                inflight.responder = responder;
            } else {
                debug!("Dropping user request {user_req:?}: an identical one is in flight");
            }
            return;
        }

        if self.inflight.len() >= RunningNode::MAX_INFLIGHT_REQUESTS {
            return;
        }

        debug!("Performing user request {user_req:?}");

        match user_req {
            UserRequest::Config => {
                let config = self.common.config.clone();
                let _ = responder.send(NodeResponse::Config(config));
            }

            UserRequest::Ping => {
                self.broadcast_to_peers(NodeRequest::Ping);
                let _ = responder.send(NodeResponse::Ping(true));
            }

            UserRequest::GetPeerInfo => {
                self.handle_get_peer_info(responder);
            }

            UserRequest::GetConnectionCount => {
                let count = self.connected_peers();
                let _ = responder.send(NodeResponse::GetConnectionCount(count));
            }

            UserRequest::Add((addr, v2transport)) => {
                let node_response = match self.handle_addnode_add_peer(addr.clone(), v2transport) {
                    Ok(_) => {
                        info!("Added peer {addr}");
                        NodeResponse::Add(true)
                    }
                    Err(err) => {
                        warn!("{err:?}");
                        NodeResponse::Add(false)
                    }
                };

                let _ = responder.send(node_response);
            }

            UserRequest::Remove(addr) => {
                let node_response = match self.handle_addnode_remove_peer(addr.clone()) {
                    Ok(_) => {
                        info!("Removed peer {addr}");
                        NodeResponse::Remove(true)
                    }
                    Err(err) => {
                        warn!("{err:?}");
                        NodeResponse::Remove(false)
                    }
                };

                let _ = responder.send(node_response);
            }

            UserRequest::Onetry((addr, v2transport)) => {
                let node_response = match self.handle_addnode_onetry_peer(addr.clone(), v2transport)
                {
                    Ok(_) => {
                        info!("Connected to peer {addr}");
                        NodeResponse::Onetry(true)
                    }
                    Err(err) => {
                        warn!("{err:?}");
                        NodeResponse::Onetry(false)
                    }
                };

                let _ = responder.send(node_response);
            }

            UserRequest::Disconnect(addr) => {
                let node_response = match self.handle_disconnect_peer(addr.clone()) {
                    Ok(_) => {
                        info!("Disconnected from peer {addr}");
                        NodeResponse::Disconnect(true)
                    }
                    Err(err) => {
                        warn!("Failed to disconnect from peer {addr}: {err:?}");
                        NodeResponse::Disconnect(false)
                    }
                };

                let _ = responder.send(node_response);
            }

            UserRequest::GetAddrManInfo => {
                let info = self.address_man.get_connection_stats();
                let _ = responder.send(NodeResponse::GetAddrManInfo(info));
            }

            UserRequest::SendTransaction(transaction) => {
                let txid = transaction.compute_txid();
                let mut mempool = self.mempool.lock().await;

                if let Err(e) = mempool.accept_to_mempool(transaction) {
                    warn!("Could not broadcast transaction {txid} due to {e}");
                    let _ = responder.send(NodeResponse::TransactionBroadcastResult(Err(e)));
                    return;
                }

                drop(mempool);

                // Announce the transaction to our peers, broadcast from mempool if requested
                self.broadcast_to_peers(NodeRequest::BroadcastTransaction(txid));
                let _ = responder.send(NodeResponse::TransactionBroadcastResult(Ok(txid)));
            }

            // Handled above, before any of the limits that apply to real requests.
            UserRequest::ReportInvalidFilterData { .. } => {}

            // The ones a peer has to answer
            UserRequest::GetCFilters {
                ref block_hashes, ..
            } if block_hashes.is_empty() => {
                let _ = responder.send(NodeResponse::CFilters(Vec::new()));
            }

            UserRequest::Block(_)
            | UserRequest::UtreexoProof(_)
            | UserRequest::MempoolTransaction(_) => {
                self.send_user_request(user_req, responder, 0);
            }

            UserRequest::GetCFilterHeaders { .. }
            | UserRequest::GetCFilters { .. }
            | UserRequest::GetCFCheckpt { .. } => {
                self.wants_compact_filters = true;
                self.send_user_request(user_req, responder, 0);
            }
        }
    }

    /// The message that asks a peer for what `user_req` wants, and the service that peer needs.
    /// `None` for requests that we answer ourselves.
    fn peer_request_for(user_req: &UserRequest) -> Option<(NodeRequest, ServiceFlags)> {
        let request = match user_req {
            UserRequest::Block(block_hash) => (
                NodeRequest::GetBlock(vec![*block_hash], WitnessMode::Full),
                ServiceFlags::NONE,
            ),

            UserRequest::UtreexoProof(block_hash) => (
                NodeRequest::GetBlockProof((*block_hash, Bitmap::default(), Bitmap::default())),
                ServiceFlags::NONE,
            ),

            UserRequest::MempoolTransaction(txid) => {
                (NodeRequest::MempoolTransaction(*txid), ServiceFlags::NONE)
            }

            UserRequest::GetCFilterHeaders {
                start_height,
                stop_hash,
            } => (
                NodeRequest::GetCFHeaders {
                    start_height: *start_height,
                    stop_hash: *stop_hash,
                },
                ServiceFlags::COMPACT_FILTERS,
            ),

            UserRequest::GetCFilters {
                start_height,
                block_hashes,
            } => (
                NodeRequest::GetFilter((*block_hashes.last()?, *start_height)),
                ServiceFlags::COMPACT_FILTERS,
            ),

            UserRequest::GetCFCheckpt { stop_hash } => (
                NodeRequest::GetCFCheckpt(*stop_hash),
                ServiceFlags::COMPACT_FILTERS,
            ),

            _ => return None,
        };

        Some(request)
    }

    /// Asks a peer for what `user_req` wants and keeps track of it until the reply arrives. If no
    /// peer can take it, `responder` is dropped, which tells the caller that it failed.
    pub(crate) fn send_user_request(
        &mut self,
        user_req: UserRequest,
        responder: oneshot::Sender<NodeResponse>,
        retries: u8,
    ) {
        let Some((request, service)) = Self::peer_request_for(&user_req) else {
            return;
        };

        let peer = match self.send_to_fast_peer(request, service) {
            Ok(peer) => peer,
            Err(error) => {
                debug!("Dropping user request {user_req:?}: no peer to send it to ({error:?})");
                return;
            }
        };

        if let UserRequest::GetCFilters { block_hashes, .. } = &user_req {
            self.inflight_filter_batches
                .insert(user_req.clone(), Vec::with_capacity(block_hashes.len()));
        }

        self.inflight_user_requests.insert(
            user_req,
            InflightUserRequest {
                peer,
                sent_at: Instant::now(),
                retries,
                responder,
            },
        );
    }

    /// Check if this block request is made by a user through the user interface and answer it
    /// back to the user if so.
    ///
    /// This function will return the given block if it isn't a user request. This is to avoid cloning
    /// the block.
    pub(crate) fn check_is_user_block_and_reply(
        &mut self,
        block: Block,
    ) -> Result<Option<Block>, WireError> {
        // If this block is a request made through the user interface, send it back to the
        // user.
        if let Some(request) = self
            .inflight_user_requests
            .remove(&UserRequest::Block(block.block_hash()))
        {
            debug!("answering user request for block {}", block.block_hash());
            request
                .responder
                .send(NodeResponse::Block(Some(block)))
                .map_err(|_| WireError::ResponseSendError)?;

            return Ok(None);
        }

        Ok(Some(block))
    }
}
