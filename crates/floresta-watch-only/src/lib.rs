// SPDX-License-Identifier: MIT OR Apache-2.0

// cargo docs customization
#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc(html_logo_url = "https://avatars.githubusercontent.com/u/249173822")]
#![doc(
    html_favicon_url = "https://raw.githubusercontent.com/getfloresta/floresta-media/master/logo_png/Icon-Green(main).png"
)]
#![allow(clippy::manual_is_multiple_of)]

use core::cmp::Ordering;
use core::fmt::Debug;
use std::path::Path;
use std::sync::RwLockReadGuard;
use std::sync::RwLockWriteGuard;

use bitcoin::Network;
use bitcoin::ScriptBuf;
use bitcoin::hashes::sha256;
use floresta_chain::BlockConsumer;
use floresta_chain::UtxoData;
pub use floresta_common::MerkleBackend;
use floresta_common::get_spk_hash;

pub mod descriptor;
pub mod kv_database;
#[cfg(any(test, feature = "memory-database"))]
pub mod memory_database;
pub mod merkle;

use bitcoin::Block;
use bitcoin::OutPoint;
use bitcoin::Transaction;
use bitcoin::TxOut;
use bitcoin::consensus::deserialize;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hash_types::Txid;
use bitcoin::hashes::Hash as HashTrait;
use bitcoin::hashes::hex::FromHex;
use bitcoin::hashes::sha256::Hash;
use floresta_common::prelude::*;
use floresta_domain::wallet::error::WatchOnlyError;
use merkle::MerkleProof;
use serde::Deserialize;
use serde::Serialize;
use sync::RwLock;
use tracing::error;

use crate::descriptor::DescriptorError;
use crate::descriptor::derive_addresses_from_descriptor;
use crate::descriptor::has_wildcard;
use crate::descriptor::parse_xpub;
use crate::kv_database::KvDatabase;

/// How much descriptors to derive each time.
const DERIVATION_COUNT: u32 = 100;

/// When an address within this many indexes of the derivation horizon receives a payment,
/// derive another batch.
const GAP_LIMIT: u32 = 20;

/// Initial index for address derivation.
const INDEX_INITIAL: u32 = 0;

/// Every address contains zero or more associated transactions, this struct defines what
/// data we store for those.
#[derive(Debug, Clone, Eq, Serialize, Deserialize)]
pub struct CachedTransaction {
    pub tx: Transaction,
    pub height: u32,
    pub merkle_block: Option<MerkleProof>,
    pub hash: Txid,
    pub position: u32,
}

impl Ord for CachedTransaction {
    fn cmp(&self, other: &Self) -> Ordering {
        self.height
            .cmp(&other.height)
            .then_with(|| self.position.cmp(&other.position))
            .then_with(|| self.hash.cmp(&other.hash))
    }
}

impl PartialOrd for CachedTransaction {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for CachedTransaction {
    fn eq(&self, other: &Self) -> bool {
        self.height == other.height && self.position == other.position && self.hash == other.hash
    }
}

impl Default for CachedTransaction {
    fn default() -> Self {
        Self {
            // A placeholder transaction with no input and no outputs, the bare-minimum to be
            // serializable
            tx: deserialize(&Vec::from_hex("010000000000ffffffff").unwrap()).unwrap(),
            height: 0,
            merkle_block: None,
            hash: Txid::all_zeros(),
            position: 0,
        }
    }
}

/// An address inside our cache, contains all information we need to satisfy electrum's requests
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedAddress {
    script_hash: Hash,
    balance: u64,
    script: ScriptBuf,
    transactions: Vec<Txid>,
    utxos: Vec<OutPoint>,
}

/// Holds some useful data about our wallet, like how many addresses we have, how many
/// transactions we have, etc.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Stats {
    pub address_count: usize,
    /// Not maintained: always zero.
    pub transaction_count: usize,
    pub utxo_count: usize,
    pub cache_height: u32,
    pub txo_count: usize,
    pub balance: u64,
    /// The next index to derive, on every descriptor.
    pub derivation_index: u32,
}

/// A wallet rescan that has not finished yet, kept so that a restart resumes it instead of
/// dropping it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RescanJob {
    /// First height of the range, or `None` for the default start (the wallet birthday).
    pub start: Option<u32>,
    /// Last height of the range, or `None` to follow the tip.
    pub stop: Option<u32>,
    /// Every cached address has been scanned from the start of the range up to this height,
    /// exclusively. `None` until the scan has got that far, and again whenever addresses
    /// whose history may predate it are added.
    pub resume: Option<u32>,
    /// The first height of the range once resolved, so a resumed scan keeps reporting its
    /// progress against the whole range.
    pub range_start: Option<u32>,
    /// The addresses that were queued for a rescan when this job was created: their history
    /// may be anywhere, so only a pass over the whole default range from its start covers
    /// them.
    pub inherited: Vec<ScriptBuf>,
    /// A pass over the default range is owed once this range is done: a descriptor was
    /// loaded while a rescan over another range ran.
    pub followup: bool,
    /// The wallet's derivation horizon when `resume` was last made to cover every address
    /// derived so far. A different horizon at a restart means addresses were derived after
    /// that, and the scan goes back a little for them.
    pub horizon: Option<u32>,
    /// How many passes in a row failed without getting further. Past a few, a start of the
    /// node no longer resumes the job by itself.
    pub failures: u32,
}

/// Public trait defining a common interface for databases to be used with our cache
pub trait AddressCacheDatabase {
    type Error: Debug + Send + Sync + 'static;
    /// Saves a new address to the database. If the address already exists, `update` should
    /// be used instead
    fn save(&self, address: &CachedAddress);
    /// Loads all addresses we have cached so far
    fn load(&self) -> Result<Vec<CachedAddress>, Self::Error>;
    /// Loads the data associated with our watch-only wallet.
    fn get_stats(&self) -> Result<Stats, Self::Error>;
    /// Saves the data associated with our watch-only wallet.
    fn save_stats(&self, stats: &Stats) -> Result<(), Self::Error>;
    /// Updates an address, probably because a new transaction arrived
    fn update(&self, address: &CachedAddress);
    /// TODO: Maybe turn this into another db
    /// Returns the height of the last block we filtered
    fn get_cache_height(&self) -> Result<u32, Self::Error>;
    /// Saves the height of the last block we filtered
    fn set_cache_height(&self, height: u32) -> Result<(), Self::Error>;
    /// Saves the descriptor of associated cache
    fn save_descriptor(&self, descriptor: &str) -> Result<(), Self::Error>;
    /// Get associated descriptors
    fn get_descriptors(&self) -> Result<Vec<String>, Self::Error>;
    /// Saves the derived addresses whose history still has to be rescanned, replacing the
    /// previous set
    fn save_pending_rescan(&self, addresses: &[ScriptBuf]) -> Result<(), Self::Error>;
    /// Loads the derived addresses whose history still has to be rescanned
    fn get_pending_rescan(&self) -> Result<Vec<ScriptBuf>, Self::Error>;
    /// Saves the rescan that has not finished yet, or removes it with `None`
    fn save_rescan_job(&self, job: Option<&RescanJob>) -> Result<(), Self::Error>;
    /// Loads the rescan that has not finished yet, if any
    fn get_rescan_job(&self) -> Result<Option<RescanJob>, Self::Error>;
    /// Get a transaction from the database
    fn get_transaction(&self, txid: &Txid) -> Result<CachedTransaction, Self::Error>;
    /// Saves a transaction to the database
    fn save_transaction(&self, tx: &CachedTransaction) -> Result<(), Self::Error>;
    /// Returns all transaction we have cached so far
    fn list_transactions(&self) -> Result<Vec<Txid>, Self::Error>;
}

struct AddressCacheInner<D: AddressCacheDatabase> {
    /// A database that will be used to persist all needed to get our address history
    database: D,
    /// Maps a hash to a cached address struct, this is basically an in-memory version
    /// of our database, used for speeding up processing a block. This hash is the electrum's
    /// script hash
    address_map: HashMap<Hash, CachedAddress>,
    /// Holds all scripts we are interested in
    script_set: HashSet<sha256::Hash>,
    /// Keeps track of all utxos we own, and the script hash they belong to
    utxo_index: HashMap<OutPoint, Hash>,
    /// Maps the script hash of a derived address to its derivation index. Not persisted,
    /// rebuilt in [`AddressCacheInner::new`].
    derived_index: HashMap<Hash, u32>,
    /// Outputs of ours that a confirmed transaction we processed spends. A block may be
    /// processed again without the one that spends its outputs, for example by a rescan that
    /// only looks for some of our addresses, and must not credit them again. Not persisted:
    /// rebuilt in [`AddressCacheInner::new`].
    spent_outputs: HashSet<OutPoint>,
    /// Addresses derived past the horizon after a payment near it. They are followed from
    /// then on, but their history in blocks already processed is only found by a rescan (a
    /// running one takes them up from about where they were derived). They leave the queue
    /// once a rescan that covered them succeeds. Mirrored in the
    /// database, so an app killed before then does not lose them.
    pending_rescan: Vec<ScriptBuf>,
}

impl<D: AddressCacheDatabase> AddressCacheInner<D>
where
    WatchOnlyError: From<<D as AddressCacheDatabase>::Error>,
{
    /// Iterates through a block, finds transactions that pay to or spend from ourselves.
    /// Returns each of them with the output it touches: the output paying us, or the output of
    /// ours an input spends.
    fn block_process(
        &mut self,
        block: &Block,
        height: u32,
        merkle: &dyn MerkleBackend,
    ) -> Vec<(Transaction, TxOut)> {
        let mut my_transactions = Vec::new();
        // Check if this transaction spends from one of our utxos
        for (position, transaction) in block.txdata.iter().enumerate() {
            for (vin, txin) in transaction.input.iter().enumerate() {
                if let Some(script) = self.utxo_index.get(&txin.previous_output) {
                    let script = self
                        .address_map
                        .get(script)
                        .expect("Can't cache a utxo for a address we don't have")
                        .to_owned();
                    let tx = self
                        .get_transaction(&txin.previous_output.txid)
                        .expect("We cached a utxo for a transaction we don't have");

                    let utxo = tx
                        .tx
                        .output
                        .get(txin.previous_output.vout as usize)
                        .expect("Did we cache an invalid utxo?");

                    // The spent output, so that a subscriber to its address hears that its
                    // balance changed
                    my_transactions.push((transaction.clone(), utxo.clone()));

                    let merkle_block = MerkleProof::from_block(block, position as u64, merkle);

                    self.cache_transaction(
                        transaction,
                        height,
                        utxo.value.to_sat(),
                        merkle_block,
                        position as u32,
                        vin,
                        true,
                        script.script_hash,
                    )
                }
            }
            // Checks if one of our addresses is the recipient of this transaction
            for (vout, output) in transaction.output.iter().enumerate() {
                let hash = get_spk_hash(&output.script_pubkey);
                if self.script_set.contains(&hash) {
                    my_transactions.push((transaction.clone(), output.clone()));

                    let merkle_block = MerkleProof::from_block(block, position as u64, merkle);

                    self.cache_transaction(
                        transaction,
                        height,
                        output.value.to_sat(),
                        merkle_block,
                        position as u32,
                        vout,
                        false,
                        hash,
                    );
                }
            }
        }
        my_transactions
    }

    fn new(database: D) -> Self {
        let scripts = database.load().expect("Could not load database");
        if database.get_stats().is_err() {
            database
                .save_stats(&Stats::default())
                .expect("Could not save stats");
        }
        let mut address_map = HashMap::new();
        let mut script_set = HashSet::new();
        let mut utxo_index = HashMap::new();
        let mut spent_outputs = HashSet::new();
        for address in scripts {
            spent_outputs.extend(Self::find_spent_outputs(&database, &address));
            for utxo in address.utxos.iter() {
                utxo_index.insert(*utxo, address.script_hash);
            }
            script_set.insert(address.script_hash);
            address_map.insert(address.script_hash, address);
        }

        let mut inner = Self {
            database,
            address_map,
            script_set,
            utxo_index,
            derived_index: HashMap::new(),
            spent_outputs,
            pending_rescan: Vec::new(),
        };

        // Addresses derived before a shutdown whose rescan never ran
        inner.pending_rescan = inner.database.get_pending_rescan().unwrap_or_else(|error| {
            error!("Could not load the addresses pending a rescan: {error:?}");
            Vec::new()
        });

        // Wallets created before this field was maintained have 100 addresses derived and
        // a `derivation_index` of 0.
        let descriptors = inner
            .database
            .get_descriptors()
            .expect("Could not load descriptors");
        let mut stats = inner.database.get_stats().expect("Could not load stats");
        if !descriptors.is_empty() {
            if stats.derivation_index < DERIVATION_COUNT {
                stats.derivation_index = DERIVATION_COUNT;
                inner
                    .database
                    .save_stats(&stats)
                    .expect("Could not save stats");
            }
            inner
                .derive_range(&descriptors, INDEX_INITIAL, stats.derivation_index)
                .expect("Stored descriptors are valid");

            // History found near the horizon before it was enforced, or by a rescan that
            // stopped early, has not derived the next batch yet. Newly derived addresses have
            // no history yet, so one pass is enough.
            let used: Vec<Hash> = inner
                .address_map
                .values()
                .filter(|address| !address.transactions.is_empty())
                .map(|address| address.script_hash)
                .collect();
            for hash in used {
                inner.maybe_derive_addresses(&hash);
            }
        }

        inner
    }

    /// The outputs paying `address` that a confirmed transaction in its history spends.
    ///
    /// Only its own history counts. A transaction may be cached for another address alone,
    /// from before we followed this one: a rescan has yet to find that spend, and it only
    /// does if the output is credited first.
    fn find_spent_outputs(database: &D, address: &CachedAddress) -> Vec<OutPoint> {
        let history: HashMap<Txid, CachedTransaction> = address
            .transactions
            .iter()
            .filter_map(|txid| match database.get_transaction(txid) {
                Ok(transaction) => Some((*txid, transaction)),
                Err(error) => {
                    error!("Could not load transaction {txid} of our history: {error:?}");
                    None
                }
            })
            .collect();

        let pays_address = |outpoint: &OutPoint| {
            history
                .get(&outpoint.txid)
                .and_then(|funding| funding.tx.output.get(outpoint.vout as usize))
                .is_some_and(|output| output.script_pubkey == address.script)
        };

        history
            .values()
            .filter(|transaction| transaction.height > 0)
            .flat_map(|transaction| &transaction.tx.input)
            .map(|input| input.previous_output)
            .filter(pays_address)
            .collect()
    }

    /// Derives `count` addresses from `start` on each descriptor and caches them, recording
    /// their derivation index. A descriptor without a wildcard is derived once, at index 0,
    /// and not recorded. Returns the derived scripts.
    fn derive_range(
        &mut self,
        descriptors: &[String],
        start: u32,
        count: u32,
    ) -> Result<Vec<ScriptBuf>, DescriptorError> {
        let mut derived = Vec::new();
        for descriptor in descriptors {
            // Without a wildcard every index yields the same scripts. They stay out of
            // `derived_index`, so that a payment to them derives no new batch.
            if !has_wildcard(descriptor)? {
                for script in derive_addresses_from_descriptor(descriptor, INDEX_INITIAL, 1)? {
                    self.cache_address(script.clone());
                    derived.push(script);
                }
                continue;
            }

            // Each path of a multipath descriptor yields a block of `count` scripts, in index
            // order, so the position modulo `count` is the index whatever the order of the paths
            let scripts = derive_addresses_from_descriptor(descriptor, start, count)?;
            for (position, script) in scripts.into_iter().enumerate() {
                let index = start + (position as u32 % count);
                self.derived_index.insert(get_spk_hash(&script), index);
                self.cache_address(script.clone());
                derived.push(script);
            }
        }

        Ok(derived)
    }

    fn get_address_utxos(&self, script_hash: &Hash) -> Option<Vec<(TxOut, OutPoint)>> {
        let address = self.address_map.get(script_hash)?;
        let utxos = &address.utxos;
        let mut address_utxos = Vec::new();
        for utxo in utxos {
            let tx = self.get_transaction(&utxo.txid)?;
            let txout = tx.tx.output.get(utxo.vout as usize)?;
            address_utxos.push((txout.clone(), *utxo));
        }

        Some(address_utxos)
    }

    fn get_transaction(&self, txid: &Txid) -> Option<CachedTransaction> {
        self.database.get_transaction(txid).ok()
    }

    /// Returns all transactions this address has, both input and outputs
    fn get_address_history(&self, script_hash: &Hash) -> Option<Vec<CachedTransaction>> {
        let cached_script = self.address_map.get(script_hash)?;
        let mut transactions: Vec<_> = cached_script
            .transactions
            .iter()
            .filter_map(|txid| self.get_transaction(txid))
            .collect();
        let mut unconfirmed = transactions.clone();

        transactions.retain(|tx| tx.height != 0);
        transactions.sort();
        unconfirmed.retain(|tx| tx.height == 0);
        transactions.extend(unconfirmed);
        Some(transactions)
    }

    /// Get [Merkle Proof]
    ///
    /// Returns none if a given Txid is an unconfirmed transaction or unrelated with your wallet, defined by the xpubs, descriptors and addresses in your `config.toml`.
    ///
    /// [Merkle Proof]: https://developer.bitcoin.org/devguide/block_chain.html#merkle-trees
    fn get_merkle_proof(&self, txid: &Txid) -> Option<MerkleProof> {
        // If a given transaction is cached, but the merkle tree doesn't exist, that means
        // it is an unconfirmed transaction.
        self.get_transaction(txid)?.clone().merkle_block
    }

    /// Adds a new address to track, should be called at wallet setup and every once in a while
    /// to cache new addresses, as we use the first ones. Only requires a script to cache.
    fn cache_address(&mut self, script_pk: ScriptBuf) {
        let hash = get_spk_hash(&script_pk);
        if self.address_map.contains_key(&hash) {
            return;
        }
        let new_address = CachedAddress {
            balance: 0,
            script: script_pk,
            script_hash: hash,
            transactions: Vec::new(),
            utxos: Vec::new(),
        };
        self.database.save(&new_address);

        self.address_map.insert(hash, new_address);
        self.script_set.insert(hash);
    }

    /// Setup is the first command that should be executed. In a new cache. It sets our wallet's
    /// state, like the height we should start scanning and the wallet's descriptor.
    fn setup(&self) -> Result<(), WatchOnlyError> {
        if self.database.get_descriptors().is_err() {
            self.database.set_cache_height(0)?;
        }
        Ok(())
    }

    fn derive_addresses(&mut self) -> Result<(), WatchOnlyError> {
        let mut stats = self.database.get_stats()?;
        let descriptors = self.database.get_descriptors()?;

        let derived = self.derive_range(&descriptors, stats.derivation_index, DERIVATION_COUNT)?;

        stats.derivation_index += DERIVATION_COUNT;
        self.database.save_stats(&stats)?;

        // A payment near the horizon is often found by a rescan, or in a block that also paid
        // the next addresses: queue them so their history in the blocks already processed
        // is looked for too. Scripts of descriptors without a wildcard come back with every
        // batch: they are not new.
        let derived = derived
            .into_iter()
            .filter(|script| self.derived_index.contains_key(&get_spk_hash(script)));
        self.pending_rescan.extend(derived);
        self.persist_pending_rescan();
        Ok(())
    }

    fn persist_pending_rescan(&self) {
        if let Err(error) = self.database.save_pending_rescan(&self.pending_rescan) {
            error!("Could not persist the addresses pending a rescan: {error:?}");
        }
    }

    /// Derives another batch if `hash` is a derived address within [`GAP_LIMIT`] of the horizon.
    fn maybe_derive_addresses(&mut self, hash: &Hash) {
        let Some(index) = self.derived_index.get(hash).copied() else {
            return;
        };
        let stats = self.database.get_stats().unwrap();
        if index + GAP_LIMIT >= stats.derivation_index {
            let res = self.derive_addresses();
            if res.is_err() {
                error!("Error deriving addresses: {res:?}");
            }
        }
    }

    fn find_unconfirmed(&self) -> Result<Vec<Transaction>, WatchOnlyError> {
        let transactions = self.database.list_transactions()?;
        let mut unconfirmed = Vec::new();

        for tx in transactions {
            let tx = self.database.get_transaction(&tx)?;
            if tx.height == 0 {
                unconfirmed.push(tx.tx);
            }
        }
        Ok(unconfirmed)
    }

    fn find_spend(&self, transaction: &Transaction) -> Vec<(usize, TxOut)> {
        let mut spends = Vec::new();
        for (idx, input) in transaction.input.iter().enumerate() {
            if self.utxo_index.contains_key(&input.previous_output) {
                let prev_tx = self.get_transaction(&input.previous_output.txid).unwrap();
                spends.push((
                    idx,
                    prev_tx.tx.output[input.previous_output.vout as usize].clone(),
                ));
            }
        }
        spends
    }

    fn cache_mempool_transaction(&mut self, transaction: &Transaction) -> Vec<TxOut> {
        let mut coins = self.find_spend(transaction);
        for (idx, spend) in coins.iter() {
            let script = self
                .address_map
                .get(&get_spk_hash(&spend.script_pubkey))
                .unwrap()
                .to_owned();
            self.cache_transaction(
                transaction,
                0,
                spend.value.to_sat(),
                MerkleProof::default(),
                0,
                *idx,
                true,
                script.script_hash,
            )
        }
        for (idx, out) in transaction.output.iter().enumerate() {
            let spk_hash = get_spk_hash(&out.script_pubkey);
            if self.script_set.contains(&spk_hash) {
                let script = self.address_map.get(&spk_hash).unwrap().to_owned();
                coins.push((idx, out.clone()));
                self.cache_transaction(
                    transaction,
                    0,
                    out.value.to_sat(),
                    MerkleProof::default(),
                    0,
                    idx,
                    true,
                    script.script_hash,
                )
            }
        }
        coins
            .iter()
            .cloned()
            .unzip::<usize, TxOut, Vec<usize>, Vec<TxOut>>()
            .1
    }

    fn save_mempool_tx(&mut self, hash: Hash, transaction_to_cache: CachedTransaction) {
        if let Some(address) = self.address_map.get_mut(&hash) {
            if !address.transactions.contains(&transaction_to_cache.hash) {
                address.transactions.push(transaction_to_cache.hash);
                self.database.update(address);
            }
        }
    }

    fn save_non_mempool_tx(
        &mut self,
        transaction: &Transaction,
        is_spend: bool,
        value: u64,
        index: usize,
        hash: Hash,
        transaction_to_cache: CachedTransaction,
    ) {
        if let Some(address) = self.address_map.get_mut(&hash) {
            // Whether the address changed and has to be written back. A transaction we already
            // list can still change it: one that spends from and pays to the same script, or
            // pays it twice, touches the address once per input and output.
            let mut changed = false;

            // This transaction is spending from this address, so we should remove the UTXO
            if is_spend {
                assert!(value <= address.balance);
                address.balance -= value;
                let input = transaction
                    .input
                    .get(index)
                    .expect("Malformed call, index is bigger than the output vector");
                let idx = address
                    .utxos
                    .iter()
                    .position(|utxo| *utxo == input.previous_output);
                if let Some(idx) = idx {
                    let utxo = address.utxos.remove(idx);
                    self.utxo_index.remove(&utxo);
                }
                self.spent_outputs.insert(input.previous_output);
                changed = true;
            } else {
                // This transaction is creating a new utxo for this address
                let utxo = OutPoint {
                    txid: transaction.compute_txid(),
                    vout: index as u32,
                };
                // Guard against re-caching the same output (e.g. a block processed by
                // both forward sync and a rescan), which would duplicate the outpoint
                // and double-count the balance. An output we know to be spent is no longer in
                // `utxos`, and its spend may not be processed again to take it back out.
                if !address.utxos.contains(&utxo) && !self.spent_outputs.contains(&utxo) {
                    address.utxos.push(utxo);
                    self.utxo_index.insert(utxo, hash);
                    address.balance += value;
                    changed = true;
                }
            }

            if !address.transactions.contains(&transaction_to_cache.hash) {
                address.transactions.push(transaction_to_cache.hash);
                changed = true;
            }
            if changed {
                self.database.update(address);
            }
        }
    }

    /// Caches a new transaction. This method may be called for addresses we don't follow yet,
    /// this automatically makes we follow this address.
    #[allow(clippy::too_many_arguments)]
    fn cache_transaction(
        &mut self,
        transaction: &Transaction,
        height: u32,
        value: u64,
        merkle_block: MerkleProof,
        position: u32,
        index: usize,
        is_spend: bool,
        hash: sha256::Hash,
    ) {
        let transaction_to_cache = CachedTransaction {
            height,
            merkle_block: Some(merkle_block),
            tx: transaction.clone(),
            hash: transaction.compute_txid(),
            position,
        };
        // A confirmed transaction can reach us again as unconfirmed, if a client broadcasts it
        // once more. Keep what we know about it: its proof, and that it did spend its inputs.
        let is_known_confirmed = height == 0
            && self
                .get_transaction(&transaction_to_cache.hash)
                .is_some_and(|known| known.height > 0);
        if !is_known_confirmed {
            self.database
                .save_transaction(&transaction_to_cache)
                .expect("Database not working");
        }

        if let Entry::Vacant(e) = self.address_map.entry(hash) {
            let script = transaction.output[index].script_pubkey.clone();
            // This means `cache_transaction` have been called with an address we don't
            // follow. This may be useful for caching new addresses without re-scanning.
            // We can track this address from now onwards, but the past history is only
            // available with full rescan
            let new_address = CachedAddress {
                balance: 0,
                script,
                script_hash: hash,
                transactions: Vec::new(),
                utxos: Vec::new(),
            };
            self.database.save(&new_address);

            e.insert(new_address);
            self.script_set.insert(hash);
        }
        self.maybe_derive_addresses(&hash);
        // Confirmed transaction
        if height > 0 {
            return self.save_non_mempool_tx(
                transaction,
                is_spend,
                value,
                index,
                hash,
                transaction_to_cache,
            );
        }
        // Unconfirmed transaction
        self.save_mempool_tx(hash, transaction_to_cache);
    }
}

/// Holds all addresses and associated transactions. We need a database with some basic
/// methods, to store all data
pub struct AddressCache<D: AddressCacheDatabase> {
    inner: RwLock<AddressCacheInner<D>>,
    merkle: Box<dyn MerkleBackend>,
}

impl<D: AddressCacheDatabase> AddressCache<D> {
    fn get_inner(&self) -> Result<RwLockReadGuard<'_, AddressCacheInner<D>>, WatchOnlyError> {
        self.inner
            .read()
            .map_err(|e| WatchOnlyError::InternalError(format!("lock poisoned: {e}")))
    }

    fn get_inner_write(
        &self,
    ) -> Result<RwLockWriteGuard<'_, AddressCacheInner<D>>, WatchOnlyError> {
        self.inner
            .write()
            .map_err(|e| WatchOnlyError::InternalError(format!("lock poisoned: {e}")))
    }
}

impl<D: AddressCacheDatabase + Sync + Send + 'static> BlockConsumer for AddressCache<D>
where
    WatchOnlyError: From<<D as AddressCacheDatabase>::Error>,
{
    fn wants_spent_utxos(&self) -> bool {
        false
    }

    fn on_block(
        &self,
        block: &Block,
        height: u32,
        _spent_utxos: Option<&HashMap<OutPoint, UtxoData>>,
    ) {
        if let Err(err) = self.block_process(block, height) {
            error!("Error processing block: {err:?}");
        }
    }
}

impl AddressCache<KvDatabase> {
    pub fn new_default(
        datadir: impl AsRef<Path>,
        merkle: impl MerkleBackend + 'static,
    ) -> Result<Self, WatchOnlyError> {
        let database = KvDatabase::new(&datadir)?;
        Ok(Self::new(database, merkle))
    }
}

pub type AddressUtxos = Vec<(TxOut, OutPoint)>;
impl<D: AddressCacheDatabase> AddressCache<D>
where
    WatchOnlyError: From<<D as AddressCacheDatabase>::Error>,
{
    pub fn new(database: D, merkle: impl MerkleBackend + 'static) -> Self {
        Self {
            inner: RwLock::new(AddressCacheInner::new(database)),
            merkle: Box::new(merkle),
        }
    }

    pub fn get_utxo(&self, outpoint: &OutPoint) -> Result<Option<TxOut>, WatchOnlyError> {
        let inner = self.get_inner()?;
        // a dirty way to check if the utxo is still unspent
        if !inner.utxo_index.contains_key(outpoint) {
            return Ok(None);
        }
        let tx = inner.get_transaction(&outpoint.txid);

        match tx {
            None => Ok(None),
            Some(tx) => Ok(Some(tx.tx.output[outpoint.vout as usize].clone())),
        }
    }

    pub fn n_cached_addresses(&self) -> Result<usize, WatchOnlyError> {
        let inner = self.get_inner()?;
        Ok(inner.address_map.len())
    }

    /// Returns the balance of this address, debts (spends) are taken in account
    pub fn get_address_balance(&self, script_hash: &Hash) -> Result<Option<u64>, WatchOnlyError> {
        let inner = self.get_inner()?;
        Ok(inner.address_map.get(script_hash).map(|a| a.balance))
    }

    pub fn get_cached_addresses(&self) -> Result<Vec<ScriptBuf>, WatchOnlyError> {
        let inner = self.get_inner()?;
        Ok(inner
            .address_map
            .values()
            .map(|address| address.script.clone())
            .collect())
    }

    pub fn bump_height(&self, height: u32) -> Result<(), WatchOnlyError> {
        let inner = self.get_inner()?;
        inner.database.set_cache_height(height)?;
        Ok(())
    }

    pub fn get_cache_height(&self) -> Result<u32, WatchOnlyError> {
        let inner = self.get_inner()?;
        Ok(inner.database.get_cache_height().unwrap_or(0))
    }

    /// Tells whether or not a descriptor is already cached
    pub fn is_cached(&self, desc: &str) -> Result<bool, WatchOnlyError> {
        let inner = self.get_inner()?;
        let known_descs = inner.database.get_descriptors()?;
        Ok(known_descs.iter().any(|s| s == desc))
    }

    /// Tells whether an address is already cached
    pub fn is_address_cached(&self, script_hash: &Hash) -> Result<bool, WatchOnlyError> {
        let inner = self.get_inner()?;
        Ok(inner.address_map.contains_key(script_hash))
    }

    /// Push a descriptor into the wallet checking whether it is already cached, returning an error if so
    pub fn push_descriptor(&self, descriptor: &str) -> Result<Vec<ScriptBuf>, WatchOnlyError> {
        if self.is_cached(descriptor)? {
            return Err(WatchOnlyError::DuplicateDescriptor {
                descriptor: descriptor.to_string(),
            });
        }

        let mut inner = self.get_inner_write()?;

        // Reach the same horizon as the descriptors already in the wallet
        let mut stats = inner.database.get_stats()?;
        let horizon = stats.derivation_index.max(DERIVATION_COUNT);
        let address_descriptors =
            inner.derive_range(&[descriptor.to_string()], INDEX_INITIAL, horizon)?;

        inner.database.save_descriptor(descriptor)?;
        stats.derivation_index = horizon;
        inner.database.save_stats(&stats)?;

        Ok(address_descriptors)
    }

    /// Adds an XPUB to the wallet, derives descriptors from it, saves these descriptors persistently,
    /// derives addresses, and caches them if they're not cached already.
    pub fn push_xpub(&self, xpub: &str, network: Network) -> Result<(), WatchOnlyError> {
        let descriptors = parse_xpub(xpub, network)?;

        for descriptor in descriptors {
            self.push_descriptor(&descriptor)?;
        }

        Ok(())
    }

    pub fn get_position(&self, txid: &Txid) -> Result<Option<u32>, WatchOnlyError> {
        let inner = self.get_inner()?;
        Ok(inner.get_transaction(txid).map(|tx| tx.position))
    }

    pub fn get_height(&self, txid: &Txid) -> Result<Option<u32>, WatchOnlyError> {
        let inner = self.get_inner()?;
        Ok(inner.get_transaction(txid).map(|tx| tx.height))
    }

    pub fn get_cached_transaction(&self, txid: &Txid) -> Result<Option<String>, WatchOnlyError> {
        let inner = self.get_inner()?;
        Ok(inner.get_transaction(txid).map(|tx| serialize_hex(&tx.tx)))
    }

    pub fn setup(&self) -> Result<(), WatchOnlyError> {
        let inner = self.get_inner()?;
        inner.setup()
    }

    pub fn block_process(
        &self,
        block: &Block,
        height: u32,
    ) -> Result<Vec<(Transaction, TxOut)>, WatchOnlyError> {
        let mut inner = self.get_inner_write()?;
        Ok(inner.block_process(block, height, self.merkle.as_ref()))
    }

    pub fn get_address_utxos(
        &self,
        script_hash: &Hash,
    ) -> Result<Option<AddressUtxos>, WatchOnlyError> {
        let inner = self.get_inner()?;
        Ok(inner.get_address_utxos(script_hash))
    }

    pub fn get_transaction(
        &self,
        txid: &Txid,
    ) -> Result<Option<CachedTransaction>, WatchOnlyError> {
        let inner = self.get_inner()?;
        Ok(inner.get_transaction(txid))
    }

    pub fn get_address_history(
        &self,
        script_hash: &Hash,
    ) -> Result<Option<Vec<CachedTransaction>>, WatchOnlyError> {
        let inner = self.get_inner()?;
        Ok(inner.get_address_history(script_hash))
    }

    /// Returns the Merkle Proof for a given txid.
    ///
    /// Fails if a given Txid is an unconfirmed transaction.
    pub fn get_merkle_proof(&self, txid: &Txid) -> Result<Option<MerkleProof>, WatchOnlyError> {
        let inner = self.get_inner()?;
        Ok(inner.get_merkle_proof(txid))
    }

    pub fn derive_addresses(&self) -> Result<(), WatchOnlyError> {
        let mut inner = self.get_inner_write()?;
        inner.derive_addresses()
    }

    /// The addresses derived past the horizon whose history in blocks already processed has
    /// not been rescanned yet. They are followed already. They stay queued, also across a
    /// restart, until [`Self::ack_addresses_rescanned`] is called after a rescan that covered
    /// them succeeds.
    pub fn get_addresses_pending_rescan(&self) -> Result<Vec<ScriptBuf>, WatchOnlyError> {
        let inner = self.get_inner()?;
        Ok(inner.pending_rescan.clone())
    }

    /// Removes from the rescan queue the addresses a successful rescan covered. Addresses
    /// queued since they were read stay queued.
    pub fn ack_addresses_rescanned(&self, addresses: &[ScriptBuf]) -> Result<(), WatchOnlyError> {
        if addresses.is_empty() {
            return Ok(());
        }
        let mut inner = self.get_inner_write()?;
        let rescanned: HashSet<&ScriptBuf> = addresses.iter().collect();
        let remaining: Vec<ScriptBuf> = inner
            .pending_rescan
            .iter()
            .filter(|address| !rescanned.contains(address))
            .cloned()
            .collect();
        if remaining.len() == inner.pending_rescan.len() {
            return Ok(());
        }
        // Saved first: if that fails, the queue in memory still matches the database
        inner.database.save_pending_rescan(&remaining)?;
        inner.pending_rescan = remaining;
        Ok(())
    }

    /// The rescan that has not finished yet, if any. See [`RescanJob`].
    pub fn get_rescan_job(&self) -> Result<Option<RescanJob>, WatchOnlyError> {
        let inner = self.get_inner()?;
        Ok(inner.database.get_rescan_job()?)
    }

    /// Saves the rescan that has not finished yet, or removes it with `None`.
    pub fn save_rescan_job(&self, job: Option<&RescanJob>) -> Result<(), WatchOnlyError> {
        let inner = self.get_inner()?;
        Ok(inner.database.save_rescan_job(job)?)
    }

    pub fn get_stats(&self) -> Result<Stats, WatchOnlyError> {
        let inner = self.get_inner()?;
        Ok(inner.database.get_stats()?)
    }

    pub fn maybe_derive_addresses(&self, hash: &Hash) -> Result<(), WatchOnlyError> {
        let mut inner = self.get_inner_write()?;
        inner.maybe_derive_addresses(hash);
        Ok(())
    }

    pub fn find_unconfirmed(&self) -> Result<Vec<Transaction>, WatchOnlyError> {
        let inner = self.get_inner()?;
        inner.find_unconfirmed()
    }

    pub fn cache_address(&self, script_pk: ScriptBuf) -> Result<(), WatchOnlyError> {
        let mut inner = self.get_inner_write()?;
        inner.cache_address(script_pk);
        Ok(())
    }

    pub fn cache_mempool_transaction(
        &self,
        transaction: &Transaction,
    ) -> Result<Vec<TxOut>, WatchOnlyError> {
        let mut inner = self.get_inner_write()?;
        Ok(inner.cache_mempool_transaction(transaction))
    }

    pub fn save_mempool_tx(
        &self,
        hash: Hash,
        transaction_to_cache: CachedTransaction,
    ) -> Result<(), WatchOnlyError> {
        let mut inner = self.get_inner_write()?;
        inner.save_mempool_tx(hash, transaction_to_cache);
        Ok(())
    }

    pub fn save_non_mempool_tx(
        &self,
        transaction: &Transaction,
        is_spend: bool,
        value: u64,
        index: usize,
        hash: Hash,
        transaction_to_cache: CachedTransaction,
    ) -> Result<(), WatchOnlyError> {
        let mut inner = self.get_inner_write()?;
        inner.save_non_mempool_tx(
            transaction,
            is_spend,
            value,
            index,
            hash,
            transaction_to_cache,
        );
        Ok(())
    }

    pub fn get_descriptors(&self) -> Result<Vec<String>, WatchOnlyError> {
        let inner = self.get_inner()?;
        Ok(inner.database.get_descriptors()?)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn cache_transaction(
        &self,
        transaction: &Transaction,
        height: u32,
        value: u64,
        merkle_block: MerkleProof,
        position: u32,
        index: usize,
        is_spend: bool,
        hash: sha256::Hash,
    ) -> Result<(), WatchOnlyError> {
        let mut inner = self.get_inner_write()?;
        inner.cache_transaction(
            transaction,
            height,
            value,
            merkle_block,
            position,
            index,
            is_spend,
            hash,
        );
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use core::str::FromStr;

    use bitcoin::Address;
    use bitcoin::Amount;
    use bitcoin::OutPoint;
    use bitcoin::ScriptBuf;
    use bitcoin::Transaction;
    use bitcoin::TxOut;
    use bitcoin::Txid;
    use bitcoin::absolute::LockTime;
    use bitcoin::address::NetworkChecked;
    use bitcoin::consensus::Decodable;
    use bitcoin::consensus::deserialize;
    use bitcoin::hashes::Hash;
    use bitcoin::hashes::hex::FromHex;
    use bitcoin::hashes::sha256;
    use bitcoin::transaction::Version;
    use floresta_chain::pruned_utreexo::merkle::ConsensusMerkle;
    use floresta_common::get_spk_hash;
    use floresta_common::prelude::*;
    use floresta_domain::wallet::error::WatchOnlyError;

    use super::AddressCache;
    use super::CachedTransaction;
    use super::memory_database::MemoryDatabase;
    use crate::AddressCacheDatabase;
    use crate::DERIVATION_COUNT;
    use crate::Stats;
    use crate::descriptor::derive_addresses_from_descriptor;
    use crate::kv_database::KvDatabase;
    use crate::merkle::MerkleProof;

    const BLOCK_FIRST_UTXO: &str = "00000020b4f594a390823c53557c5a449fa12413cbbae02be529c11c4eb320ff8e000000dd1211eb35ca09dc0ee519b0f79319fae6ed32c66f8bbf353c38513e2132c435474d81633c4b011e195a220002010000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff0403edce01feffffff028df2052a0100000016001481113cad52683679a83e76f76f84a4cfe36f75010000000000000000776a24aa21a9ed67863b4f356b7b9f3aab7a2037615989ef844a0917fb0a1dcd6c23a383ee346b4c4fecc7daa2490047304402203768ff10a948a2dd1825cc5a3b0d336d819ea68b5711add1390b290bf3b1cba202201d15e73791b2df4c0904fc3f7c7b2f22ab77762958e9bc76c625138ad3a04d290100012000000000000000000000000000000000000000000000000000000000000000000000000002000000000101be07b18750559a418d144f1530be380aa5f28a68a0269d6b2d0e6ff3ff25f3200000000000feffffff0240420f00000000001600142b6a2924aa9b1b115d1ac3098b0ba0e6ed510f2a326f55d94c060000160014c2ed86a626ee74d854a12c9bb6a9b72a80c0ddc50247304402204c47f6783800831bd2c75f44d8430bf4d962175349dc04d690a617de6c1eaed502200ffe70188a6e5ad89871b2acb4d0f732c2256c7ed641d2934c6e84069c792abc012103ba174d9c66078cf813d0ac54f5b19b5fe75104596bdd6c1731d9436ad8776f41ecce0100";
    const BLOCK_SPEND: &str = "000000203ea734fa2c8dee7d3194878c9eaf6e83a629f79b3076ec857793995e01010000eb99c679c0305a1ac0f5eb2a07a9f080616105e605b92b8c06129a2451899225ab5481633c4b011e0b26720102020000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff0403efce01feffffff026ef2052a01000000225120a1a1b1376d5165617a50a6d2f59abc984ead8a92df2b25f94b53dbc2151824730000000000000000776a24aa21a9ed1b4c48a7220572ff3ab3d2d1c9231854cb62542fbb1e0a4b21ebbbcde8d652bc4c4fecc7daa2490047304402204b37c41fce11918df010cea4151737868111575df07f7f2945d372e32a6d11dd02201658873a8228d7982df6bdbfff5d0cad1d6f07ee400e2179e8eaad8d115b7ed001000120000000000000000000000000000000000000000000000000000000000000000000000000020000000001017ca523c5e6df0c014e837279ab49be1676a9fe7571c3989aeba1e5d534f4054a0000000000fdffffff01d2410f00000000001600142b6a2924aa9b1b115d1ac3098b0ba0e6ed510f2a02473044022071b8583ba1f10531b68cb5bd269fb0e75714c20c5a8bce49d8a2307d27a082df022069a978dac00dd9d5761aa48c7acc881617fa4d2573476b11685596b17d437595012103b193d06bd0533d053f959b50e3132861527e5a7a49ad59c5e80a265ff6a77605eece0100";

    fn deserialize_from_str<T: Decodable>(thing: &str) -> T {
        let hex = Vec::from_hex(thing).unwrap();
        deserialize(&hex).unwrap()
    }

    fn get_test_cache() -> AddressCache<MemoryDatabase> {
        let database = MemoryDatabase::new();
        AddressCache::new(database, ConsensusMerkle)
    }

    fn get_test_address() -> (Address<NetworkChecked>, sha256::Hash) {
        let address = Address::from_str("tb1q9d4zjf92nvd3zhg6cvyckzaqumk4zre26x02q9")
            .unwrap()
            .assume_checked();
        let script_hash = get_spk_hash(&address.script_pubkey());
        (address, script_hash)
    }

    #[test]
    fn test_create() {
        let _ = get_test_cache();
    }

    #[test]
    fn test_cache_address() {
        let (address, script_hash) = get_test_address();
        let cache = get_test_cache();
        // Should have no address before caching
        assert_eq!(cache.n_cached_addresses().unwrap(), 0);

        cache.cache_address(address.script_pubkey()).unwrap();
        // Assert we indeed have one cached address
        assert_eq!(cache.n_cached_addresses().unwrap(), 1);
        assert_eq!(cache.get_address_balance(&script_hash).unwrap(), Some(0));
        assert_eq!(
            cache.get_address_history(&script_hash).unwrap(),
            Some(Vec::new())
        );
    }

    #[test]
    fn test_cache_transaction() {
        // Signet transaction with id 6bb0665122c7dcecc6e6c45b6384ee2bdce148aea097896e6f3e9e08070353ea
        // block hash 0000009298f9e75a91fa763c78b66d1555cb059d9ca9d45601eed2b95166a151.
        let transaction = "020000000001017ca523c5e6df0c014e837279ab49be1676a9fe7571c3989aeba1e5d534f4054a0000000000fdffffff01d2410f00000000001600142b6a2924aa9b1b115d1ac3098b0ba0e6ed510f2a02473044022071b8583ba1f10531b68cb5bd269fb0e75714c20c5a8bce49d8a2307d27a082df022069a978dac00dd9d5761aa48c7acc881617fa4d2573476b11685596b17d437595012103b193d06bd0533d053f959b50e3132861527e5a7a49ad59c5e80a265ff6a77605eece0100";
        let transaction = Vec::from_hex(transaction).unwrap();
        let transaction = deserialize(&transaction).unwrap();

        let merkle_block = "0100000000000000ea530307089e3e6f6e8997a0ae48e1dc2bee84635bc4e6c6ecdcc7225166b06b010000000000000034086ef398efcdec47b37241221c8f4613e02bc31026cc74d07ddb3092e6d6e7";
        let merkle_block = Vec::from_hex(merkle_block).unwrap();
        let merkle_block = deserialize(&merkle_block).unwrap();

        let (_, script_hash) = get_test_address();
        let cache = get_test_cache();

        cache
            .cache_transaction(
                &transaction,
                118511,
                transaction.output[0].value.to_sat(),
                merkle_block,
                1,
                0,
                false,
                get_spk_hash(&transaction.output[0].script_pubkey),
            )
            .unwrap();

        assert_eq!(
            script_hash,
            get_spk_hash(&transaction.output[0].script_pubkey)
        );

        let balance = cache.get_address_balance(&script_hash).unwrap();
        let history = cache.get_address_history(&script_hash).unwrap().unwrap();
        let cached_merkle_block = cache
            .get_merkle_proof(&transaction.compute_txid())
            .unwrap()
            .unwrap();
        assert_eq!(balance, Some(999890));
        assert_eq!(
            Ok(history[0].hash),
            Txid::from_str("6bb0665122c7dcecc6e6c45b6384ee2bdce148aea097896e6f3e9e08070353ea")
        );
        let expected_hashes = Vec::from([String::from(
            "e7d6e69230db7dd074cc2610c32be013468f1c224172b347eccdef98f36e0834",
        )]);

        assert_eq!(cached_merkle_block.pos, 1u64);
        assert_eq!(cached_merkle_block.to_string_array(), expected_hashes);

        // TESTS FOR SMALL, HELPER FUNCTIONS

        // [get_position]
        assert_eq!(
            cache
                .get_position(&transaction.compute_txid())
                .unwrap()
                .unwrap(),
            1
        );

        // [get_height]
        assert_eq!(
            cache
                .get_height(&transaction.compute_txid())
                .unwrap()
                .unwrap(),
            118511
        );

        // [get_cached_transaction]
        assert!(
            cache
                .get_cached_transaction(&transaction.compute_txid())
                .unwrap()
                .is_some()
        );

        // [get_address_utxos]
        let tx_out = transaction.output[0].clone();
        let outpoint = OutPoint {
            txid: transaction.compute_txid(),
            vout: 0,
        };
        assert_eq!(
            cache.get_address_utxos(&script_hash).unwrap().unwrap(),
            vec![(tx_out, outpoint)]
        );

        // [find_unconfirmed] Caching am unconfirmed transaction
        let transaction = "01000000010b7e3ac7e68944dc7a7115362391c3b7975d60f4fbe4af0ca924a172bfe7a7d9000000006b483045022100e0ff6984e5c2e16df6f309b759b75e04adf6930593b6043cd9134f87efb7e07c02206544a9f265f6041f0e3e2bd11a95ea75a112d3dc05647a9b01eca0d352feeb380121024f9c3deb05e81a3ddb17dadcf283fb132894aa70ab127395a03a3e9d382f13a3ffffffff022c92ae00000000001976a914ca9755ffb8f0e5aeca43478d8620e1a35b3baada88acc0894601000000001976a914b62ad08a3ffc469e9c0df75d1ceca49a88345fc888ac00000000";
        let transaction = Vec::from_hex(transaction).unwrap();
        let transaction = deserialize(&transaction).unwrap();

        cache
            .cache_transaction(
                &transaction,
                0,
                transaction.output[1].value.to_sat(),
                MerkleProof::default(),
                2,
                1,
                false,
                get_spk_hash(&transaction.output[1].script_pubkey),
            )
            .unwrap();

        assert_eq!(
            cache.find_unconfirmed().unwrap()[0].compute_txid(),
            transaction.compute_txid()
        );
    }

    #[test]
    fn test_process_block() {
        let (address, script_hash) = get_test_address();
        let cache = get_test_cache();
        cache.cache_address(address.script_pubkey()).unwrap();

        let block = "000000203ea734fa2c8dee7d3194878c9eaf6e83a629f79b3076ec857793995e01010000eb99c679c0305a1ac0f5eb2a07a9f080616105e605b92b8c06129a2451899225ab5481633c4b011e0b26720102020000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff0403efce01feffffff026ef2052a01000000225120a1a1b1376d5165617a50a6d2f59abc984ead8a92df2b25f94b53dbc2151824730000000000000000776a24aa21a9ed1b4c48a7220572ff3ab3d2d1c9231854cb62542fbb1e0a4b21ebbbcde8d652bc4c4fecc7daa2490047304402204b37c41fce11918df010cea4151737868111575df07f7f2945d372e32a6d11dd02201658873a8228d7982df6bdbfff5d0cad1d6f07ee400e2179e8eaad8d115b7ed001000120000000000000000000000000000000000000000000000000000000000000000000000000020000000001017ca523c5e6df0c014e837279ab49be1676a9fe7571c3989aeba1e5d534f4054a0000000000fdffffff01d2410f00000000001600142b6a2924aa9b1b115d1ac3098b0ba0e6ed510f2a02473044022071b8583ba1f10531b68cb5bd269fb0e75714c20c5a8bce49d8a2307d27a082df022069a978dac00dd9d5761aa48c7acc881617fa4d2573476b11685596b17d437595012103b193d06bd0533d053f959b50e3132861527e5a7a49ad59c5e80a265ff6a77605eece0100";
        let block = deserialize(&Vec::from_hex(block).unwrap()).unwrap();
        cache.block_process(&block, 118511).unwrap();

        let balance = cache.get_address_balance(&script_hash).unwrap();
        let history = cache.get_address_history(&script_hash).unwrap().unwrap();
        let transaction_id =
            Txid::from_str("6bb0665122c7dcecc6e6c45b6384ee2bdce148aea097896e6f3e9e08070353ea")
                .unwrap();
        let cached_merkle_block = cache.get_merkle_proof(&transaction_id).unwrap().unwrap();
        assert_eq!(balance, Some(999890));
        assert_eq!(
            history[0].hash,
            Txid::from_str("6bb0665122c7dcecc6e6c45b6384ee2bdce148aea097896e6f3e9e08070353ea")
                .unwrap()
        );
        let expected_hashes = Vec::from([String::from(
            "e7d6e69230db7dd074cc2610c32be013468f1c224172b347eccdef98f36e0834",
        )]);

        assert_eq!(cached_merkle_block.pos, 1u64);
        assert_eq!(cached_merkle_block.to_string_array(), expected_hashes);

        // TESTS FOR SMALL HELPER FUNCTIONS

        // [bump_height], [get_cache_height], [set_cache_height]
        cache.bump_height(118511).unwrap();
        assert_eq!(cache.get_cache_height().unwrap(), 118511);

        // [is_cached], [push_descriptor]
        let desc = "wsh(sortedmulti(1,[54ff5a12/48h/1h/0h/2h]tpubDDw6pwZA3hYxcSN32q7a5ynsKmWr4BbkBNHydHPKkM4BZwUfiK7tQ26h7USm8kA1E2FvCy7f7Er7QXKF8RNptATywydARtzgrxuPDwyYv4x/<0;1>/*,[bcf969c0/48h/1h/0h/2h]tpubDEFdgZdCPgQBTNtGj4h6AehK79Jm4LH54JrYBJjAtHMLEAth7LuY87awx9ZMiCURFzFWhxToRJK6xp39aqeJWrG5nuW3eBnXeMJcvDeDxfp/<0;1>/*))#fuw35j0q";
        cache.push_descriptor(desc).unwrap();
        assert!(cache.is_cached(desc).unwrap());

        // [derive_addresses]
        cache.derive_addresses().unwrap();
        assert_eq!(
            cache.get_stats().unwrap().derivation_index,
            2 * DERIVATION_COUNT
        );
    }

    const DESC_A: &str = "wpkh([54ff5a12/48h/1h/0h/2h]tpubDDw6pwZA3hYxcSN32q7a5ynsKmWr4BbkBNHydHPKkM4BZwUfiK7tQ26h7USm8kA1E2FvCy7f7Er7QXKF8RNptATywydARtzgrxuPDwyYv4x/0/*)";
    const DESC_B: &str = "wpkh([bcf969c0/48h/1h/0h/2h]tpubDEFdgZdCPgQBTNtGj4h6AehK79Jm4LH54JrYBJjAtHMLEAth7LuY87awx9ZMiCURFzFWhxToRJK6xp39aqeJWrG5nuW3eBnXeMJcvDeDxfp/0/*)";

    fn script_at(descriptor: &str, index: u32) -> ScriptBuf {
        derive_addresses_from_descriptor(descriptor, index, 1).unwrap()[0].clone()
    }

    fn pay<D: AddressCacheDatabase>(cache: &AddressCache<D>, script: &ScriptBuf)
    where
        WatchOnlyError: From<D::Error>,
    {
        let tx = Transaction {
            version: Version::ONE,
            lock_time: LockTime::ZERO,
            input: Vec::new(),
            output: vec![TxOut {
                value: Amount::from_sat(1000),
                script_pubkey: script.clone(),
            }],
        };

        cache
            .cache_transaction(
                &tx,
                1,
                1000,
                MerkleProof::default(),
                0,
                0,
                false,
                get_spk_hash(script),
            )
            .unwrap();
    }

    fn derivation_index<D: AddressCacheDatabase>(cache: &AddressCache<D>) -> u32
    where
        WatchOnlyError: From<D::Error>,
    {
        cache.get_stats().unwrap().derivation_index
    }

    #[test]
    fn test_push_descriptor_sets_derivation_index() {
        let cache = get_test_cache();
        cache.push_descriptor(DESC_A).unwrap();

        assert_eq!(derivation_index(&cache), DERIVATION_COUNT);
        assert!(
            cache
                .is_address_cached(&get_spk_hash(&script_at(DESC_A, 99)))
                .unwrap()
        );
        assert!(
            !cache
                .is_address_cached(&get_spk_hash(&script_at(DESC_A, 100)))
                .unwrap()
        );
    }

    #[test]
    fn test_payment_near_horizon_derives_more() {
        let cache = get_test_cache();
        cache.push_descriptor(DESC_A).unwrap();

        pay(&cache, &script_at(DESC_A, 85));

        assert_eq!(derivation_index(&cache), 2 * DERIVATION_COUNT);
        assert!(
            cache
                .is_address_cached(&get_spk_hash(&script_at(DESC_A, 150)))
                .unwrap()
        );
    }

    #[test]
    fn test_payment_far_from_horizon_does_not_derive() {
        let cache = get_test_cache();
        cache.push_descriptor(DESC_A).unwrap();

        pay(&cache, &script_at(DESC_A, 10));

        assert_eq!(derivation_index(&cache), DERIVATION_COUNT);
    }

    #[test]
    fn test_payment_to_unknown_address_does_not_derive() {
        let cache = get_test_cache();
        cache.push_descriptor(DESC_A).unwrap();

        let (address, _) = get_test_address();
        pay(&cache, &address.script_pubkey());

        assert_eq!(derivation_index(&cache), DERIVATION_COUNT);
    }

    #[test]
    fn test_late_descriptor_reaches_the_horizon() {
        let cache = get_test_cache();
        cache.push_descriptor(DESC_A).unwrap();
        pay(&cache, &script_at(DESC_A, 85));
        assert_eq!(derivation_index(&cache), 2 * DERIVATION_COUNT);

        cache.push_descriptor(DESC_B).unwrap();

        assert_eq!(derivation_index(&cache), 2 * DERIVATION_COUNT);
        assert!(
            cache
                .is_address_cached(&get_spk_hash(&script_at(DESC_B, 199)))
                .unwrap()
        );
        assert!(
            !cache
                .is_address_cached(&get_spk_hash(&script_at(DESC_B, 200)))
                .unwrap()
        );
    }

    #[test]
    fn test_derivation_survives_reload() {
        let datadir = std::env::temp_dir().join(format!("{}.floresta", rand::random::<u32>()));
        let cache = AddressCache::new(KvDatabase::new(&datadir).unwrap(), ConsensusMerkle);
        cache.push_descriptor(DESC_A).unwrap();
        pay(&cache, &script_at(DESC_A, 85));
        assert_eq!(derivation_index(&cache), 2 * DERIVATION_COUNT);
        drop(cache);

        let cache = AddressCache::new(KvDatabase::new(&datadir).unwrap(), ConsensusMerkle);
        pay(&cache, &script_at(DESC_A, 190));
        let index = derivation_index(&cache);
        drop(cache);
        std::fs::remove_dir_all(&datadir).unwrap();

        assert_eq!(index, 3 * DERIVATION_COUNT);
    }

    const XPUB_A: &str = "[54ff5a12/48h/1h/0h/2h]tpubDDw6pwZA3hYxcSN32q7a5ynsKmWr4BbkBNHydHPKkM4BZwUfiK7tQ26h7USm8kA1E2FvCy7f7Er7QXKF8RNptATywydARtzgrxuPDwyYv4x";

    /// Pays the change path of a multipath descriptor past the first batch, and checks that
    /// both paths are derived to the same horizon.
    fn check_multipath_derivation(paths: &str) {
        let multipath = format!("wpkh({XPUB_A}/{paths}/*)");
        let receive = format!("wpkh({XPUB_A}/0/*)");
        let change = format!("wpkh({XPUB_A}/1/*)");
        let is_cached = |cache: &AddressCache<MemoryDatabase>, descriptor: &str, index: u32| {
            cache
                .is_address_cached(&get_spk_hash(&script_at(descriptor, index)))
                .unwrap()
        };

        let cache = get_test_cache();
        cache.push_descriptor(&multipath).unwrap();

        pay(&cache, &script_at(&change, 10));
        assert_eq!(derivation_index(&cache), DERIVATION_COUNT);

        pay(&cache, &script_at(&change, 85));
        assert_eq!(derivation_index(&cache), 2 * DERIVATION_COUNT);

        pay(&cache, &script_at(&change, 110));
        assert_eq!(derivation_index(&cache), 2 * DERIVATION_COUNT);

        pay(&cache, &script_at(&change, 185));
        assert_eq!(derivation_index(&cache), 3 * DERIVATION_COUNT);

        for descriptor in [&receive, &change] {
            assert!(is_cached(&cache, descriptor, 299));
            assert!(!is_cached(&cache, descriptor, 300));
        }
    }

    #[test]
    fn test_multipath_descriptor_derives_both_paths() {
        check_multipath_derivation("<0;1>");
        check_multipath_derivation("<1;0>");
    }

    #[test]
    fn test_payment_to_descriptor_without_wildcard_does_not_derive() {
        let single = "wpkh(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)";
        let cache = get_test_cache();
        cache.push_descriptor(DESC_A).unwrap();
        cache.push_descriptor(single).unwrap();

        pay(&cache, &script_at(single, 0));

        assert_eq!(derivation_index(&cache), DERIVATION_COUNT);
    }

    #[test]
    fn test_wallet_from_before_the_fix_is_migrated() {
        // Such a wallet has 100 addresses derived and a `derivation_index` of 0
        let database = MemoryDatabase::new();
        database.save_descriptor(DESC_A).unwrap();
        database.save_stats(&Stats::default()).unwrap();

        let cache = AddressCache::new(database, ConsensusMerkle);

        assert_eq!(derivation_index(&cache), DERIVATION_COUNT);
    }

    /// A block whose only transaction pays `value` to `script` from `spending`, or from
    /// nowhere in particular.
    fn block_paying(script: &ScriptBuf, value: u64, spending: Option<OutPoint>) -> bitcoin::Block {
        use bitcoin::Sequence;
        use bitcoin::TxIn;
        use bitcoin::Witness;

        let mut block: bitcoin::Block = deserialize_from_str(BLOCK_FIRST_UTXO);
        block.txdata = vec![Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: spending.unwrap_or_else(OutPoint::null),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(value),
                script_pubkey: script.clone(),
            }],
        }];
        block
    }

    fn temp_datadir(name: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(format!(
            "./tmp-db/{}.{name}.floresta",
            rand::random::<u32>()
        ))
    }

    #[test]
    fn test_spent_outputs_are_reported_for_notification() {
        let ours = script_at(DESC_A, 0);
        // A script we don't follow
        let theirs = script_at(DESC_B, 0);
        let cache = get_test_cache();
        cache.cache_address(ours.clone()).unwrap();

        let funding = block_paying(&ours, 10_000, None);
        let funding_txid = funding.txdata[0].compute_txid();
        assert_eq!(cache.block_process(&funding, 1).unwrap().len(), 1);

        // Spends our only coin, paying someone else: nothing is received, but the address
        // that lost its coin has to be told.
        let spend = block_paying(
            &theirs,
            9_000,
            Some(OutPoint {
                txid: funding_txid,
                vout: 0,
            }),
        );
        let touched = cache.block_process(&spend, 2).unwrap();
        assert_eq!(touched.len(), 1);
        assert_eq!(touched[0].1.script_pubkey, ours);
        assert_eq!(touched[0].1.value.to_sat(), 10_000);
        assert_eq!(
            cache.get_address_balance(&get_spk_hash(&ours)).unwrap(),
            Some(0)
        );
    }

    #[test]
    fn test_addresses_derived_near_the_horizon_are_queued_for_a_rescan() {
        let single = "wpkh(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)";
        let cache = get_test_cache();
        cache.push_descriptor(DESC_A).unwrap();
        cache.push_descriptor(single).unwrap();
        // Loading a descriptor rescans all of its addresses anyway
        assert!(cache.get_addresses_pending_rescan().unwrap().is_empty());

        pay(&cache, &script_at(DESC_A, 10));
        assert!(cache.get_addresses_pending_rescan().unwrap().is_empty());

        pay(&cache, &script_at(DESC_A, 85));
        let pending = cache.get_addresses_pending_rescan().unwrap();
        // Only the new batch: not the script of the descriptor without a wildcard, which
        // every batch derives again
        assert_eq!(pending.len(), DERIVATION_COUNT as usize);
        assert!(pending.contains(&script_at(DESC_A, 100)));
        assert!(pending.contains(&script_at(DESC_A, 199)));
        // Reading does not dequeue: only a rescan that covered them does
        assert_eq!(cache.get_addresses_pending_rescan().unwrap(), pending);

        // Derived while that rescan ran: not covered by it, so still queued after the ack
        pay(&cache, &script_at(DESC_A, 185));
        cache.ack_addresses_rescanned(&pending).unwrap();
        let rest = cache.get_addresses_pending_rescan().unwrap();
        assert_eq!(rest.len(), DERIVATION_COUNT as usize);
        assert!(rest.contains(&script_at(DESC_A, 200)));
        assert!(!rest.contains(&script_at(DESC_A, 150)));
    }

    #[test]
    fn test_addresses_pending_a_rescan_survive_a_restart() {
        let datadir = temp_datadir("pending");
        {
            let cache = AddressCache::new(KvDatabase::new(&datadir).unwrap(), ConsensusMerkle);
            cache.push_descriptor(DESC_A).unwrap();
            // Derives the next batch, and the app is killed before anything rescans it
            pay(&cache, &script_at(DESC_A, 85));
        }

        let cache = AddressCache::new(KvDatabase::new(&datadir).unwrap(), ConsensusMerkle);
        let pending = cache.get_addresses_pending_rescan().unwrap();
        assert_eq!(pending.len(), DERIVATION_COUNT as usize);
        assert!(pending.contains(&script_at(DESC_A, 150)));
        drop(cache);

        // Read but never acknowledged (the app was killed during the rescan): still there
        let cache = AddressCache::new(KvDatabase::new(&datadir).unwrap(), ConsensusMerkle);
        assert_eq!(cache.get_addresses_pending_rescan().unwrap(), pending);
        cache.ack_addresses_rescanned(&pending).unwrap();
        drop(cache);

        // Acknowledged is gone, also across a restart
        let cache = AddressCache::new(KvDatabase::new(&datadir).unwrap(), ConsensusMerkle);
        assert!(cache.get_addresses_pending_rescan().unwrap().is_empty());
        drop(cache);
        std::fs::remove_dir_all(&datadir).unwrap();
    }

    #[test]
    fn test_history_near_the_horizon_derives_more_at_startup() {
        let datadir = temp_datadir("upgrade");
        {
            // A wallet written before the horizon was enforced: the first 100 addresses, with
            // a payment at index 95 and nothing derived past it.
            let cache = AddressCache::new(KvDatabase::new(&datadir).unwrap(), ConsensusMerkle);
            for script in derive_addresses_from_descriptor(DESC_A, 0, DERIVATION_COUNT).unwrap() {
                cache.cache_address(script).unwrap();
            }
            pay(&cache, &script_at(DESC_A, 95));
        }
        KvDatabase::new(&datadir)
            .unwrap()
            .save_descriptor(DESC_A)
            .unwrap();

        let cache = AddressCache::new(KvDatabase::new(&datadir).unwrap(), ConsensusMerkle);
        assert_eq!(derivation_index(&cache), 2 * DERIVATION_COUNT);
        let pending = cache.get_addresses_pending_rescan().unwrap();
        assert_eq!(pending.len(), DERIVATION_COUNT as usize);
        assert!(pending.contains(&script_at(DESC_A, 100)));
        drop(cache);
        std::fs::remove_dir_all(&datadir).unwrap();
    }

    #[test]
    fn test_rescan_finds_the_history_of_addresses_derived_later() {
        let cache = get_test_cache();
        cache.push_descriptor(DESC_A).unwrap();

        // Pays an address past the horizon: processed, but not ours yet
        let early = block_paying(&script_at(DESC_A, 150), 5_000, None);
        assert!(cache.block_process(&early, 1).unwrap().is_empty());

        // A payment near the horizon derives the batch that holds index 150
        cache
            .block_process(&block_paying(&script_at(DESC_A, 85), 1_000, None), 2)
            .unwrap();
        let hash = get_spk_hash(&script_at(DESC_A, 150));
        assert_eq!(cache.get_address_history(&hash).unwrap(), Some(Vec::new()));

        // The follow-up rescan over the queued addresses matches the early block again
        let pending = cache.get_addresses_pending_rescan().unwrap();
        assert!(pending.contains(&script_at(DESC_A, 150)));
        assert_eq!(cache.block_process(&early, 1).unwrap().len(), 1);

        let history = cache.get_address_history(&hash).unwrap().unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].hash, early.txdata[0].compute_txid());
        assert_eq!(cache.get_address_balance(&hash).unwrap(), Some(5_000));
    }

    #[test]
    fn test_rescan_pass_reprocessing_in_order_keeps_spent_coins_spent() {
        let cache = get_test_cache();
        cache.push_descriptor(DESC_A).unwrap();
        let old = script_at(DESC_A, 5);
        let old_hash = get_spk_hash(&old);
        let new = script_at(DESC_A, 150);
        let new_hash = get_spk_hash(&new);

        // b1 pays an old address and one past the horizon, b2 spends the old coin
        let mut b1 = block_paying(&old, 7_000, None);
        b1.txdata[0].output.push(TxOut {
            value: Amount::from_sat(3_000),
            script_pubkey: new.clone(),
        });
        let b1_txid = b1.txdata[0].compute_txid();
        let b2 = block_paying(
            &script_at(DESC_B, 0),
            6_000,
            Some(OutPoint {
                txid: b1_txid,
                vout: 0,
            }),
        );
        cache.block_process(&b1, 1).unwrap();
        cache.block_process(&b2, 2).unwrap();
        assert_eq!(cache.get_address_balance(&old_hash).unwrap(), Some(0));

        // A payment near the horizon derives the batch holding index 150
        pay(&cache, &script_at(DESC_A, 85));
        assert!(cache.get_addresses_pending_rescan().unwrap().contains(&new));

        // The extra pass scans every wallet address, so it matches b2 as well as b1 and
        // replays them in order: the old coin is credited and spent again, not resurrected
        cache.block_process(&b1, 1).unwrap();
        cache.block_process(&b2, 2).unwrap();

        assert_eq!(cache.get_address_balance(&old_hash).unwrap(), Some(0));
        assert!(
            cache
                .get_address_utxos(&old_hash)
                .unwrap()
                .unwrap()
                .is_empty()
        );
        assert_eq!(cache.get_address_balance(&new_hash).unwrap(), Some(3_000));
        assert_eq!(
            cache.get_address_history(&old_hash).unwrap().unwrap().len(),
            2
        );
    }

    /// Funds `script` in one block and spends it in the next, processes both and returns them.
    fn fund_and_spend<D: AddressCacheDatabase>(
        cache: &AddressCache<D>,
        script: &ScriptBuf,
    ) -> (bitcoin::Block, bitcoin::Block)
    where
        WatchOnlyError: From<<D as AddressCacheDatabase>::Error>,
    {
        let funding = block_paying(script, 7_000, None);
        let outpoint = OutPoint {
            txid: funding.txdata[0].compute_txid(),
            vout: 0,
        };
        let spend = block_paying(&script_at(DESC_B, 0), 6_000, Some(outpoint));
        cache.block_process(&funding, 1).unwrap();
        cache.block_process(&spend, 2).unwrap();
        (funding, spend)
    }

    fn assert_spent<D: AddressCacheDatabase>(cache: &AddressCache<D>, script: &ScriptBuf)
    where
        WatchOnlyError: From<<D as AddressCacheDatabase>::Error>,
    {
        let hash = get_spk_hash(script);
        assert_eq!(cache.get_address_balance(&hash).unwrap(), Some(0));
        assert!(cache.get_address_utxos(&hash).unwrap().unwrap().is_empty());
        assert_eq!(cache.get_address_history(&hash).unwrap().unwrap().len(), 2);
    }

    #[test]
    fn test_replaying_a_funding_block_alone_keeps_the_coin_spent() {
        let ours = script_at(DESC_A, 0);
        let cache = get_test_cache();
        cache.cache_address(ours.clone()).unwrap();

        let (funding, spend) = fund_and_spend(&cache, &ours);
        assert_spent(&cache, &ours);

        // A rescan for another script of the same block doesn't match the spending block
        cache.block_process(&funding, 1).unwrap();
        assert_spent(&cache, &ours);

        cache.block_process(&spend, 2).unwrap();
        assert_spent(&cache, &ours);
    }

    #[test]
    fn test_spent_coins_stay_spent_across_a_restart() {
        let datadir = temp_datadir("spent-outputs");
        let ours = script_at(DESC_A, 0);
        let funding = {
            let cache = AddressCache::new(KvDatabase::new(&datadir).unwrap(), ConsensusMerkle);
            cache.cache_address(ours.clone()).unwrap();
            fund_and_spend(&cache, &ours).0
        };

        let cache = AddressCache::new(KvDatabase::new(&datadir).unwrap(), ConsensusMerkle);
        cache.block_process(&funding, 1).unwrap();
        assert_spent(&cache, &ours);
    }

    #[test]
    fn test_a_spend_cached_for_another_address_is_still_found_later() {
        let datadir = temp_datadir("spend-of-later-address");
        let known = script_at(DESC_A, 0);
        let later = script_at(DESC_A, 1);

        // `later` is paid along with `known`, and spent back to `known`, before we follow it
        let mut funding = block_paying(&known, 7_000, None);
        funding.txdata[0].output.push(TxOut {
            value: Amount::from_sat(3_000),
            script_pubkey: later.clone(),
        });
        let spend = block_paying(
            &known,
            2_000,
            Some(OutPoint {
                txid: funding.txdata[0].compute_txid(),
                vout: 1,
            }),
        );
        {
            let cache = AddressCache::new(KvDatabase::new(&datadir).unwrap(), ConsensusMerkle);
            cache.cache_address(known.clone()).unwrap();
            cache.block_process(&funding, 1).unwrap();
            cache.block_process(&spend, 2).unwrap();
        }

        let cache = AddressCache::new(KvDatabase::new(&datadir).unwrap(), ConsensusMerkle);
        cache.cache_address(later.clone()).unwrap();
        cache.block_process(&funding, 1).unwrap();
        cache.block_process(&spend, 2).unwrap();

        assert_spent(&cache, &later);
        assert_eq!(
            cache.get_address_balance(&get_spk_hash(&known)).unwrap(),
            Some(9_000)
        );
    }

    #[test]
    fn test_an_unconfirmed_spend_does_not_block_the_credit() {
        let datadir = temp_datadir("unconfirmed-spend");
        let ours = script_at(DESC_A, 0);
        let hash = get_spk_hash(&ours);
        let funding = block_paying(&ours, 7_000, None);
        let spend = block_paying(
            &ours,
            6_000,
            Some(OutPoint {
                txid: funding.txdata[0].compute_txid(),
                vout: 0,
            }),
        );
        {
            let cache = AddressCache::new(KvDatabase::new(&datadir).unwrap(), ConsensusMerkle);
            cache.cache_address(ours.clone()).unwrap();
            for block in [&funding, &spend] {
                cache.cache_mempool_transaction(&block.txdata[0]).unwrap();
            }
        }

        // Only the payment confirms
        let cache = AddressCache::new(KvDatabase::new(&datadir).unwrap(), ConsensusMerkle);
        cache.block_process(&funding, 1).unwrap();
        assert_eq!(cache.get_address_balance(&hash).unwrap(), Some(7_000));

        cache.block_process(&spend, 2).unwrap();
        assert_eq!(cache.get_address_balance(&hash).unwrap(), Some(6_000));
    }

    #[test]
    fn test_broadcasting_a_confirmed_spend_again_keeps_it_confirmed() {
        let datadir = temp_datadir("rebroadcast-spend");
        let ours = script_at(DESC_A, 0);
        let hash = get_spk_hash(&ours);
        let funding = block_paying(&ours, 7_000, None);
        // Pays the change back to us, so that the mempool caches it
        let spend = block_paying(
            &ours,
            6_000,
            Some(OutPoint {
                txid: funding.txdata[0].compute_txid(),
                vout: 0,
            }),
        );
        let spend_txid = spend.txdata[0].compute_txid();
        {
            let cache = AddressCache::new(KvDatabase::new(&datadir).unwrap(), ConsensusMerkle);
            cache.cache_address(ours.clone()).unwrap();
            cache.block_process(&funding, 1).unwrap();
            cache.block_process(&spend, 2).unwrap();
            cache.cache_mempool_transaction(&spend.txdata[0]).unwrap();
            assert_eq!(cache.get_height(&spend_txid).unwrap(), Some(2));
        }

        let cache = AddressCache::new(KvDatabase::new(&datadir).unwrap(), ConsensusMerkle);
        cache.block_process(&funding, 1).unwrap();
        assert_eq!(cache.get_address_balance(&hash).unwrap(), Some(6_000));
    }

    #[test]
    fn test_a_full_rescan_corrects_a_coin_that_was_credited_again() {
        let ours = script_at(DESC_A, 0);
        let cache = get_test_cache();
        cache.cache_address(ours.clone()).unwrap();
        let (funding, spend) = fund_and_spend(&cache, &ours);

        // What replaying the funding block alone used to do
        cache.inner.write().unwrap().spent_outputs.clear();
        cache.block_process(&funding, 1).unwrap();
        assert_eq!(
            cache.get_address_balance(&get_spk_hash(&ours)).unwrap(),
            Some(7_000)
        );

        cache.block_process(&funding, 1).unwrap();
        cache.block_process(&spend, 2).unwrap();
        assert_spent(&cache, &ours);
    }

    #[test]
    fn test_multiple_transaction() {
        let block1 = deserialize_from_str(BLOCK_FIRST_UTXO);
        let block2 = deserialize_from_str(BLOCK_SPEND);

        let spk = ScriptBuf::from_hex("00142b6a2924aa9b1b115d1ac3098b0ba0e6ed510f2a")
            .expect("Valid address");
        let script_hash = get_spk_hash(&spk);
        let cache = get_test_cache();

        cache.cache_address(spk).unwrap();

        cache.block_process(&block1, 118511).unwrap();
        cache.block_process(&block2, 118509).unwrap();

        let address = cache.inner.read().unwrap();
        let address = address.address_map.get(&script_hash).unwrap();

        assert_eq!(address.transactions.len(), 2);
        assert_eq!(address.utxos.len(), 1);
    }

    #[test]
    fn test_redelivered_self_spend_is_persisted() {
        use bitcoin::Amount;
        use bitcoin::Block;
        use bitcoin::OutPoint;
        use bitcoin::Sequence;
        use bitcoin::Transaction;
        use bitcoin::TxIn;
        use bitcoin::TxOut;
        use bitcoin::Witness;
        use bitcoin::absolute::LockTime;
        use bitcoin::transaction::Version;

        let spk = ScriptBuf::from_hex("00142b6a2924aa9b1b115d1ac3098b0ba0e6ed510f2a")
            .expect("Valid address");
        let script_hash = get_spk_hash(&spk);
        let pay_to_us = |value| TxOut {
            value: Amount::from_sat(value),
            script_pubkey: spk.clone(),
        };
        let spending = |previous_output| TxIn {
            previous_output,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        };
        let transaction = |input, output| Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![input],
            output: vec![output],
        };
        let block_with = |tx| {
            let mut block: Block = deserialize_from_str(BLOCK_FIRST_UTXO);
            block.txdata = vec![tx];
            block
        };

        // `funding` pays us; `self_spend` spends that output and pays the change back to the
        // same script.
        let funding = transaction(spending(OutPoint::null()), pay_to_us(10_000));
        let funding_outpoint = OutPoint {
            txid: funding.compute_txid(),
            vout: 0,
        };
        let self_spend = transaction(spending(funding_outpoint), pay_to_us(9_000));
        let change_outpoint = OutPoint {
            txid: self_spend.compute_txid(),
            vout: 0,
        };

        let cache = get_test_cache();
        cache.cache_address(spk).unwrap();

        // The spending block connects while a rescan is still on its way to the funding one,
        // so the spend goes unnoticed; the rescan then delivers both, in order.
        cache
            .block_process(&block_with(self_spend.clone()), 2)
            .unwrap();
        cache.block_process(&block_with(funding), 1).unwrap();
        cache.block_process(&block_with(self_spend), 2).unwrap();

        let inner = cache.inner.read().unwrap();
        let in_memory = inner.address_map.get(&script_hash).unwrap();
        assert_eq!(in_memory.utxos, vec![change_outpoint]);
        assert_eq!(in_memory.balance, 9_000);

        // What a restart would load. The spend was for a transaction the address already
        // listed (it received its change first), which used to skip the write.
        let persisted = crate::AddressCacheDatabase::load(&inner.database).unwrap();
        let persisted = persisted
            .iter()
            .find(|address| address.script_hash == script_hash)
            .unwrap();
        assert_eq!(persisted.utxos, vec![change_outpoint]);
        assert_eq!(persisted.balance, 9_000);
    }

    #[test]
    fn test_reprocess_same_output_is_idempotent() {
        let block1 = deserialize_from_str(BLOCK_FIRST_UTXO);

        let spk = ScriptBuf::from_hex("00142b6a2924aa9b1b115d1ac3098b0ba0e6ed510f2a")
            .expect("Valid address");
        let script_hash = get_spk_hash(&spk);
        let cache = get_test_cache();

        cache.cache_address(spk).unwrap();

        cache.block_process(&block1, 118511).unwrap();
        let balance_once = cache.get_address_balance(&script_hash).unwrap();

        // Reprocessing the same block (e.g. a rescan over an already-synced chain)
        // must not duplicate the UTXO or double-count the balance.
        cache.block_process(&block1, 118511).unwrap();

        let address = cache.inner.read().unwrap();
        let address = address.address_map.get(&script_hash).unwrap();

        assert_eq!(address.utxos.len(), 1);
        assert_eq!(Some(address.balance), balance_once);
    }

    #[test]
    fn test_cached_transaction_ordering_and_equality() {
        let tx_at = |height, position, hash_byte| CachedTransaction {
            height,
            position,
            hash: Txid::from_byte_array([hash_byte; 32]),
            tx: bitcoin::Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: Vec::new(),
                output: Vec::new(),
            },
            merkle_block: None,
        };

        let tx1 = tx_at(100, 2, 1);
        let tx2 = tx_at(100, 5, 2);
        let tx3 = tx_at(101, 0, 3);

        // Same block, different position: distinct and ordered by position
        assert_ne!(tx1, tx2);
        assert!(tx1 < tx2);

        // Same height and position, different txid: distinct and ordered by txid
        let tx1_other_hash = tx_at(100, 2, 9);
        assert_ne!(tx1, tx1_other_hash);
        assert!(tx1 < tx1_other_hash);

        // Same height, position and txid: equal
        assert_eq!(tx1, tx1.clone());

        // Height takes precedence over position
        assert!(tx2 < tx3);

        let mut txs = vec![tx3.clone(), tx2.clone(), tx1.clone()];
        txs.sort();
        assert_eq!(txs, vec![tx1, tx2, tx3]);
    }

    #[test]
    fn test_address_history_orders_by_position_within_block() {
        // Two different transactions paying to the test address, confirmed in the same block.
        let mut tx_a: bitcoin::Transaction = deserialize_from_str(
            "020000000001017ca523c5e6df0c014e837279ab49be1676a9fe7571c3989aeba1e5d534f4054a0000000000fdffffff01d2410f00000000001600142b6a2924aa9b1b115d1ac3098b0ba0e6ed510f2a02473044022071b8583ba1f10531b68cb5bd269fb0e75714c20c5a8bce49d8a2307d27a082df022069a978dac00dd9d5761aa48c7acc881617fa4d2573476b11685596b17d437595012103b193d06bd0533d053f959b50e3132861527e5a7a49ad59c5e80a265ff6a77605eece0100",
        );
        let mut tx_b = tx_a.clone();
        tx_b.output[0].value = bitcoin::Amount::from_sat(1_000);
        tx_a.output[0].value = bitcoin::Amount::from_sat(2_000);

        let (_, script_hash) = get_test_address();
        let cache = get_test_cache();

        // Cache the later transaction first, so insertion order differs from block order
        for (tx, position) in [(&tx_b, 5), (&tx_a, 2)] {
            cache
                .cache_transaction(
                    tx,
                    118511,
                    tx.output[0].value.to_sat(),
                    MerkleProof::default(),
                    position,
                    0,
                    false,
                    script_hash,
                )
                .unwrap();
        }

        let history = cache.get_address_history(&script_hash).unwrap().unwrap();
        let history: Vec<_> = history.iter().map(|tx| (tx.position, tx.hash)).collect();
        assert_eq!(
            history,
            vec![(2, tx_a.compute_txid()), (5, tx_b.compute_txid())]
        );
    }
}
