// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <rpc/lip005.h>

#include <chain.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/lip005_state.h>
#include <consensus/lip005_tx.h>
#include <consensus/lip007.h>
#include <consensus/lip007_accounts.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <crypto/common.h>
#include <fs.h>
#include <hash.h>
#include <lip005_view.h>
#include <node/blockstorage.h>
#include <node/context.h>
#include <node/miner.h>
#include <random.h>
#include <rpc/protocol.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <streams.h>
#include <sync.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <util/system.h>
#include <util/time.h>
#include <validation.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <chrono>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace {

const RPCArg ID{"id", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Registration ID in wire order"};
const RPCArg BUNDLE{"bundle", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Bundle ID in wire order"};
const RPCArg TIP{"tip", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Expected bestblock from getlip005info"};
const RPCResult BESTBLOCK{RPCResult::Type::STR_HEX, "bestblock", "Litecoin block hash"};
const RPCResult HEIGHT{RPCResult::Type::NUM, "height", "Litecoin block height"};
const RPCResult ORIGIN{RPCResult::Type::OBJ, "origin", "Opening coinbase output", {
    {RPCResult::Type::STR_HEX, "blockhash", "Litecoin block hash"},
    {RPCResult::Type::NUM, "vout", "Output index"},
}};

RPCResult OutpointResult(const std::string& key)
{
    return {RPCResult::Type::OBJ, key, "Current treasury output, or null if empty", {
        {RPCResult::Type::STR_HEX, "txid", "Litecoin transaction ID"},
        {RPCResult::Type::NUM, "vout", "Output index"},
    }, /*skip_type_check=*/true};
}

// Identifiers and programs are raw bytes. Only Litecoin block hashes and txids
// use the reversed display order accepted by ParseHashV.
uint256 ParseID(const UniValue& value, const std::string& name)
{
    if (!value.isStr() || value.get_str().size() != 64 || !IsHex(value.get_str()) ||
        value.get_str().find_first_of("ABCDEF") != std::string::npos) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, name + " must be 32 bytes of lowercase hex in wire order");
    }
    return uint256{ParseHex(value.get_str())};
}

UniValue TipResult(ChainstateManager& chainman, const UniValue* expected = nullptr) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    const auto* tip = chainman.ActiveTip();
    if (!tip) throw JSONRPCError(RPC_IN_WARMUP, "Chainstate not ready");
    if (expected) {
        if (!expected->isStr()) throw JSONRPCError(RPC_INVALID_PARAMETER, "tip must be a block hash");
        if (ParseHashV(*expected, "tip") != tip->GetBlockHash()) {
            throw JSONRPCError(RPC_VERIFY_ERROR, "Stale Litecoin tip");
        }
    }
    RequireLIP005Ready(chainman.ActiveChainstate());
    UniValue result{UniValue::VOBJ};
    result.pushKV("bestblock", tip->GetBlockHash().GetHex());
    result.pushKV("height", tip->nHeight);
    return result;
}

const lip005::State& PegState(ChainstateManager& chainman) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    static const lip005::State empty;
    if (!chainman.ActiveTip() || !LIP005ActiveAfter(chainman.ActiveTip()->pprev, chainman)) return empty;
    return chainman.ActiveChainstate().CoinsTip().GetLIP005State();
}

const lip005::RegistrationState& Registration(ChainstateManager& chainman, const uint256& id) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    const auto& registrations = PegState(chainman).registrations;
    auto it = registrations.find(id);
    if (it == registrations.end()) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unknown LIP005 registration");
    return it->second;
}

const lip005::BundleState& LiveBundle(const lip005::RegistrationState& reg, const uint256& id)
{
    if (reg.authorized && reg.authorized->id == id) return *reg.authorized;
    for (const auto& bundle : reg.pending) {
        if (bundle.id == id) return bundle;
    }
    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unknown or non-live LIP005 bundle");
}

UniValue OriginToJSON(const lip005::Origin& origin)
{
    UniValue result{UniValue::VOBJ};
    result.pushKV("blockhash", origin.block.GetHex());
    result.pushKV("vout", origin.index);
    return result;
}

UniValue EscrowToJSON(const COutPoint& outpoint)
{
    if (outpoint.IsNull()) return NullUniValue;
    UniValue result{UniValue::VOBJ};
    result.pushKV("txid", outpoint.hash.GetHex());
    result.pushKV("vout", outpoint.n);
    return result;
}

RPCHelpMan getlip005info()
{
    return RPCHelpMan{"getlip005info",
        "Return the current LIP005 deployment and occupied registration slots.",
        {},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            BESTBLOCK, HEIGHT,
            {RPCResult::Type::STR, "network", "Litecoin network name"},
            {RPCResult::Type::NUM, "activationheight", "Configured regtest height, even before activation. For BIP8 and BIP9, the first enforcing height when nextactive is true. Otherwise null.", {}, /*skip_type_check=*/true},
            {RPCResult::Type::OBJ, "parameters", "LIP005 and LIP007 v3 parameters, even when disabled", {
                {RPCResult::Type::NUM, "lifecyclewindow", "Blocks following a registration or retirement proposal"},
                {RPCResult::Type::NUM, "lifecyclethreshold", "Minimum acknowledgments at the end of that window"},
                {RPCResult::Type::NUM, "admissionwindow", "Maximum age of a request reference in blocks, inclusive"},
                {RPCResult::Type::NUM, "votingwindow", "Maximum number of voting blocks after a bundle proposal"},
                {RPCResult::Type::NUM, "approvalscore", "Score that immediately authorizes a bundle"},
                {RPCResult::Type::NUM, "payoutwindow", "Blocks following authorization in which payment is allowed"},
                {RPCResult::Type::NUM, "maxpending", "Pending bundles per registration"},
                {RPCResult::Type::NUM, "maxrequests", "Requests per bundle"},
                {RPCResult::Type::NUM, "maxmessagebytes", "Bytes per message"},
                {RPCResult::Type::NUM, "maxcoinbasebytes", "Qualifying coinbase script bytes per block"},
                {RPCResult::Type::NUM, "depositconfirmations", "Litecoin confirmations for LIP007 credit"},
                {RPCResult::Type::NUM, "rewardmaturity", "Sidechain blocks until LIP007 miner fees mature"},
            }},
            {RPCResult::Type::BOOL, "nextactive", "Whether the next block enforces LIP005"},
            {RPCResult::Type::ARR, "slots", "256 entries in slot order", {
                {RPCResult::Type::STR_HEX, "", "Registration ID or null", {}, /*skip_type_check=*/true},
            }},
        }},
        RPCExamples{HelpExampleCli("getlip005info", "")},
        [](const RPCHelpMan&, const JSONRPCRequest& request) {
            auto& chainman = EnsureAnyChainman(request.context);
            LOCK(cs_main);
            UniValue result = TipResult(chainman);
            result.pushKV("network", chainman.GetParams().NetworkIDString());
            const auto& consensus = chainman.GetConsensus();
            auto activation = consensus.lip005_height;
            const auto* tip = chainman.ActiveTip();
            const bool next_active = LIP005ActiveAfter(tip, chainman);
            if (!activation && next_active) {
                activation = chainman.m_versionbitscache.StateSinceHeight(tip, consensus, Consensus::DEPLOYMENT_LIP005);
            }
            result.pushKV("activationheight", activation ? UniValue{*activation} : NullUniValue);
            result.pushKV("nextactive", next_active);
            UniValue parameters{UniValue::VOBJ};
            parameters.pushKV("lifecyclewindow", lip005::LIFECYCLE_WINDOW);
            parameters.pushKV("lifecyclethreshold", lip005::LIFECYCLE_THRESHOLD);
            parameters.pushKV("admissionwindow", lip005::ADMISSION_WINDOW);
            parameters.pushKV("votingwindow", lip005::VOTING_WINDOW);
            parameters.pushKV("approvalscore", lip005::APPROVAL_SCORE);
            parameters.pushKV("payoutwindow", lip005::PAYOUT_WINDOW);
            parameters.pushKV("maxpending", lip005::MAX_PENDING);
            parameters.pushKV("maxrequests", lip005::MAX_REQUESTS);
            parameters.pushKV("maxmessagebytes", lip005::MAX_MESSAGE_SIZE);
            parameters.pushKV("maxcoinbasebytes", lip005::MAX_COINBASE_BYTES);
            parameters.pushKV("depositconfirmations", lip007::DEPOSIT_CONFIRMATIONS);
            parameters.pushKV("rewardmaturity", lip007::REWARD_MATURITY);
            result.pushKV("parameters", std::move(parameters));
            std::array<UniValue, 256> slots;
            for (const auto& [id, reg] : PegState(chainman).registrations) {
                slots[reg.proposal.slot] = HexStr(id);
            }
            UniValue array{UniValue::VARR};
            array.push_backV(slots.begin(), slots.end());
            result.pushKV("slots", std::move(array));
            return result;
        }};
}

// A cursor is a Litecoin block hash. Only cache the state at the end of the
// last page. A restart, cache miss or change of branch uses validated undo.
[[noreturn]] void HistoryUnavailable()
{
    throw JSONRPCError(RPC_DATABASE_ERROR, "LIP005 history unavailable. Retry on an unpruned node with full history");
}

void RequireHistoryBranch(ChainstateManager& chainman, const CBlockIndex* anchor) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    if (!chainman.ActiveChain().Contains(anchor)) {
        throw JSONRPCError(RPC_VERIFY_ERROR, "Litecoin history changed. Retry from the same cursor");
    }
}

lip005::Undo ReadHistoryUndo(ChainstateManager& chainman, const CBlockIndex& index)
{
    lip005::UndoRecord record;
    {
        LOCK(cs_main);
        RequireHistoryBranch(chainman, &index);
        if (!chainman.ActiveChainstate().CoinsTip().GetLIP005Undo(index.GetBlockHash(), record)) HistoryUnavailable();
    }
    if (record.height != index.nHeight || record.parent != index.pprev->GetBlockHash() ||
        record.checksum != record.Checksum(index.GetBlockHash())) {
        HistoryUnavailable();
    }
    return std::move(record.undo);
}

lip005::State HistoryStart(node::NodeContext& context, const CBlockIndex* parent, bool use_cache = true)
{
    auto& chainman = EnsureChainman(context);
    const auto& params = chainman.GetConsensus();
    if (!LIP005ActiveAfter(parent->pprev, chainman)) return {};

    std::shared_ptr<const lip005::Snapshot> snapshot;
    const CBlockIndex* index;
    {
        LOCK(cs_main);
        RequireHistoryBranch(chainman, parent);
        RequireLIP005Ready(chainman.ActiveChainstate());
        if (use_cache && context.peg_cursor && context.peg_cursor->Matches(params, parent->nHeight, parent->GetBlockHash())) {
            snapshot = context.peg_cursor;
            index = parent;
        } else {
            index = chainman.ActiveTip();
            snapshot = chainman.ActiveChainstate().CoinsTip().GetLIP005Snapshot();
            if (!snapshot || !snapshot->Matches(params, index->nHeight, index->GetBlockHash())) HistoryUnavailable();
        }
    }
    // Never hold the chain lock over a long catch-up or while replaying blocks.
    auto state = snapshot->state;
    for (; index != parent; index = index->pprev) {
        context.rpc_interruption_point();
        if (!lip005::ApplyUndo(state, ReadHistoryUndo(chainman, *index))) HistoryUnavailable();
    }
    return state;
}

UniValue HistoryBlock(const CBlockIndex& index, bool connect)
{
    UniValue entry{UniValue::VOBJ};
    entry.pushKV("action", connect ? "connect" : "disconnect");
    entry.pushKV("blockhash", index.GetBlockHash().GetHex());
    entry.pushKV("parent", index.pprev->GetBlockHash().GetHex());
    entry.pushKV("height", index.nHeight);
    return entry;
}

UniValue PegEvent(const std::string& type, const uint256& bundle)
{
    UniValue event{UniValue::VOBJ};
    event.pushKV("type", type);
    event.pushKV("bundle", HexStr(bundle));
    return event;
}

void AppendPegEvents(UniValue& events, const lip007::PegBlock& peg, const std::vector<uint256>& txids,
                     const lip005::RegistrationState& before, const lip005::State& next)
{
    bool paid{false};
    for (size_t i = 0; i < txids.size(); ++i) {
        UniValue event{UniValue::VOBJ};
        if (const auto* credit = std::get_if<lip007::DepositCredit>(&peg.operations[i])) {
            event.pushKV("type", "deposit");
            event.pushKV("recipient", HexStr(credit->recipient));
            event.pushKV("amount", credit->amount);
        } else {
            const auto& bundle = *before.authorized;
            event = PegEvent("paid", bundle.id);
            event.pushKV("amount", bundle.payload->payout);
            event.pushKV("fee", bundle.payload->fee);
            paid = true;
        }
        event.pushKV("txid", txids[i].GetHex());
        events.push_back(std::move(event));
    }
    if (before.authorized && !paid && !peg.authorized) {
        events.push_back(PegEvent("expired", before.authorized->id));
    }
    for (const auto& pending : before.pending) {
        if (peg.authorized == pending.id) {
            events.push_back(PegEvent("approved", pending.id));
        } else if (!peg.live.count(pending.id)) {
            events.push_back(PegEvent("failed", pending.id));
        }
    }

    const auto current = next.registrations.find(peg.registration);
    if (current == next.registrations.end()) return;
    for (const auto& bundle : current->second.pending) {
        if (bundle.origin.height == peg.height) {
            auto proposed = PegEvent("proposed", bundle.id);
            proposed.pushKV("proposal", HexStr(lip005::EncodeScript(*bundle.payload)));
            proposed.pushKV("vout", bundle.origin.index);
            events.push_back(std::move(proposed));
            continue;
        }
        const auto prior = std::find_if(before.pending.begin(), before.pending.end(),
                                        [&](const auto& b) { return b.id == bundle.id; });
        if (prior == before.pending.end()) HistoryUnavailable();
        if (prior->score == bundle.score) continue;
        auto vote = PegEvent("score", bundle.id);
        vote.pushKV("score", bundle.score);
        events.push_back(std::move(vote));
    }
}

// Use the same replay path as chainstate recovery and the LIP007 account
// projection. Never infer accepted proposals by just scanning OP_RETURNs.
UniValue ConnectHistory(const uint256& id, const CBlockIndex& index, const ChainstateManager& chainman, lip005::State& state)
{
    const auto& params = chainman.GetConsensus();
    auto entry = HistoryBlock(index, true);
    UniValue events{UniValue::VARR};
    if (LIP005ActiveAfter(index.pprev, chainman)) {
        CBlock block;
        if (!node::ReadBlockFromDisk(block, &index, params)) HistoryUnavailable();
        const uint32_t height = index.nHeight;
        lip005::BlockView replay{state, height};
        std::vector<uint256> txids;
        for (const auto& tx : block.vtx) {
            std::optional<uint256> operation;
            if (!replay.Apply(*tx, nullptr, &operation)) HistoryUnavailable();
            if (operation == id) txids.push_back(tx->GetHash());
        }
        auto next = std::move(replay).Finish(params.hashGenesisBlock, index.GetBlockHash(), block.vtx[0]->vout);
        const auto old = state.registrations.find(id);
        if (old != state.registrations.end() && old->second.status != lip005::Status::PROPOSED) {
            const auto peg = lip007::ExtractPegBlock(id, height, block, state, next);
            if (!peg || peg->operations.size() != txids.size()) HistoryUnavailable();
            AppendPegEvents(events, *peg, txids, old->second, next);
        }
        state = std::move(next);
    }
    const auto found = state.registrations.find(id);
    const auto* reg = found == state.registrations.end() ? nullptr : &found->second;
    entry.pushKV("phase", !reg ? "absent" : reg->status == lip005::Status::PROPOSED ? "proposed" :
                          reg->status == lip005::Status::ACTIVE ? "active" : "retiring");
    if (reg && reg->vote) entry.pushKV("approvals", reg->vote->approvals);
    entry.pushKV("vaultbalance", reg ? reg->escrow : 0);
    entry.pushKV("events", std::move(events));
    return entry;
}

UniValue ReadHistory(node::NodeContext& context, const uint256& id, const uint256& after, int limit, int timeout)
{
    auto& chainman = EnsureChainman(context);
    const auto& params = chainman.GetConsensus();
    if (!params.LIP005TrackingHeight()) throw JSONRPCError(RPC_INVALID_PARAMETER, "LIP005 deployment disabled");
    if (timeout) {
        WAIT_LOCK(g_best_block_mutex, lock);
        g_best_block_cv.wait_for(lock, std::chrono::milliseconds{timeout}, [&] {
            return g_best_block != after || !IsRPCRunning();
        });
        if (!IsRPCRunning()) throw JSONRPCError(RPC_CLIENT_NOT_CONNECTED, "Shutting down");
    }

    UniValue result;
    UniValue blocks{UniValue::VARR};
    const CBlockIndex* tip;
    const CBlockIndex* cursor;
    std::vector<const CBlockIndex*> connects;
    {
        LOCK(cs_main);
        result = TipResult(chainman);
        tip = chainman.ActiveTip();
        cursor = chainman.m_blockman.LookupBlockIndex(after);
        if (!cursor) throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unknown Litecoin history cursor");
        const auto& chain = chainman.ActiveChain();
        // The caller already has the disconnected events. Return only the
        // hashes needed to remove them, newest first, even on a pruned node.
        while (!chain.Contains(cursor) && limit > 0) {
            if (!cursor->pprev) throw JSONRPCError(RPC_INVALID_PARAMETER, "Disconnected history cursor");
            blocks.push_back(HistoryBlock(*cursor, false));
            cursor = cursor->pprev;
            --limit;
        }
        for (auto next = cursor; limit > 0 && next != tip; --limit) {
            next = chain.Next(next);
            connects.push_back(next);
        }
    }

    std::shared_ptr<const lip005::Snapshot> checkpoint;
    if (!connects.empty()) {
        auto state = HistoryStart(context, cursor);
        for (const auto* index : connects) {
            context.rpc_interruption_point();
            blocks.push_back(ConnectHistory(id, *index, chainman, state));
            cursor = index;
        }
        checkpoint = std::make_shared<lip005::Snapshot>(lip005::Snapshot::ForTip(
            params, cursor->nHeight, cursor->GetBlockHash(), std::move(state)));
    }
    {
        LOCK(cs_main);
        RequireHistoryBranch(chainman, tip);
        RequireLIP005Ready(chainman.ActiveChainstate());
        if (checkpoint) context.peg_cursor = std::move(checkpoint);
    }
    result.pushKV("registration", HexStr(id));
    result.pushKV("blocks", std::move(blocks));
    result.pushKV("cursor", cursor->GetBlockHash().GetHex());
    result.pushKV("more", cursor != tip);
    return result;
}

RPCHelpMan getlip005events()
{
    return RPCHelpMan{"getlip005events",
        "Follow one registration from an exclusive Litecoin block hash. Supply the returned cursor for the next page.\n"
        "Undo disconnected blocks in the order returned, then apply connected blocks. Keep a local undo log.\n"
        "An unknown registration has phase absent. Missing block or undo history returns error -20 without a partial page.",
        {ID,
            {"after", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Last processed block hash, or the genesis hash for a full replay"},
            {"limit", RPCArg::Type::NUM, RPCArg::Default{100}, "Maximum number of blocks, 1 to 100"},
            {"timeout", RPCArg::Type::NUM, RPCArg::Default{0}, "Wait up to 60000 milliseconds if already caught up. Zero returns immediately"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            BESTBLOCK, HEIGHT,
            {RPCResult::Type::STR_HEX, "registration", "Requested registration ID"},
            {RPCResult::Type::STR_HEX, "cursor", "Block hash after applying this page"},
            {RPCResult::Type::BOOL, "more", "More blocks to process at the reported bestblock"},
            {RPCResult::Type::ARR, "blocks", "Disconnects followed by connects, including empty heights", {
                {RPCResult::Type::OBJ, "", "", {
                    {RPCResult::Type::STR, "action", "disconnect or connect"},
                    {RPCResult::Type::STR_HEX, "blockhash", "Block hash"},
                    {RPCResult::Type::STR_HEX, "parent", "Previous block hash"},
                    HEIGHT,
                    {RPCResult::Type::STR, "phase", true, "After connect, absent, proposed, active or retiring"},
                    {RPCResult::Type::NUM, "approvals", true, "Approvals if a lifecycle vote is open"},
                    {RPCResult::Type::NUM, "vaultbalance", true, "Treasury after connect in litoshis"},
                    {RPCResult::Type::ARR, "events", true, "On connect, transactions in block order followed by bundle changes", {
                        {RPCResult::Type::OBJ, "", "", {
                            {RPCResult::Type::STR, "type", "deposit, paid, expired, approved, failed, score or proposed"},
                            {RPCResult::Type::NUM, "score", true, "New score of a pending bundle after a vote"},
                            {RPCResult::Type::STR_HEX, "txid", true, "Deposit or payout transaction ID"},
                            {RPCResult::Type::STR_HEX, "recipient", true, "Deposit recipient program"},
                            {RPCResult::Type::NUM, "amount", true, "Net deposit or payout in litoshis"},
                            {RPCResult::Type::NUM, "fee", true, "Payout miner fee in litoshis"},
                            {RPCResult::Type::STR_HEX, "bundle", true, "Bundle ID for all events except deposits"},
                            {RPCResult::Type::STR_HEX, "proposal", true, "Accepted bundle script"},
                            {RPCResult::Type::NUM, "vout", true, "Proposal coinbase output index"},
                        }},
                    }},
                }},
            }},
        }},
        RPCExamples{HelpExampleCli("getlip005events", "\"id\" \"after\" 100 10000")},
        [](const RPCHelpMan&, const JSONRPCRequest& request) {
            const auto id = ParseID(request.params[0], "id");
            const auto after = ParseHashV(request.params[1], "after");
            const int limit = request.params[2].isNull() ? 100 : ToIntegral<int>(request.params[2].getValStr()).value_or(-1);
            const int timeout = request.params[3].isNull() ? 0 : ToIntegral<int>(request.params[3].getValStr()).value_or(-1);
            if (limit < 1 || limit > 100 || timeout < 0 || timeout > 60000) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid history limit or timeout");
            }
            return ReadHistory(EnsureAnyNodeContext(request.context), id, after, limit, timeout);
        }};
}

UniValue RegistrationResult(UniValue result, const lip005::RegistrationState& reg)
{
    result.pushKV("slot", reg.proposal.slot);
    switch (reg.status) {
    case lip005::Status::PROPOSED: result.pushKV("state", "proposed"); break;
    case lip005::Status::ACTIVE: result.pushKV("state", "active"); break;
    case lip005::Status::RETIRING: result.pushKV("state", "retiring"); break;
    }
    result.pushKV("proposal", HexStr(lip005::EncodeScript(reg.proposal)));
    result.pushKV("origin", OriginToJSON(reg.origin));
    result.pushKV("activation", reg.activation_height ? UniValue{reg.activation.GetHex()} : NullUniValue);
    UniValue vote;
    if (reg.vote) {
        vote.setObject();
        vote.pushKV("action", reg.status == lip005::Status::PROPOSED ? "activate" : "retire");
        vote.pushKV("origin", OriginToJSON(reg.vote->origin));
        vote.pushKV("approvals", reg.vote->approvals);
        vote.pushKV("lastvote", reg.vote->origin.height + lip005::LIFECYCLE_WINDOW);
        vote.pushKV("ackscript", HexStr(lip005::EncodeScript(lip005::Acknowledge{reg.vote->id})));
    }
    result.pushKV("vote", std::move(vote));
    result.pushKV("vaultbalance", reg.escrow);
    result.pushKV("outpoint", EscrowToJSON(reg.outpoint));
    UniValue pending{UniValue::VARR};
    for (const auto& bundle : reg.pending) pending.push_back(HexStr(bundle.id));
    result.pushKV("pending", std::move(pending));
    result.pushKV("authorized", reg.authorized ? UniValue{HexStr(reg.authorized->id)} : NullUniValue);
    return result;
}

RPCHelpMan getlip005registration()
{
    return RPCHelpMan{"getlip005registration",
        "Return the registration, lifecycle vote and escrow at the specified tip.",
        {ID, TIP},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            BESTBLOCK, HEIGHT,
            {RPCResult::Type::NUM, "slot", "Slot number"},
            {RPCResult::Type::STR, "state", "proposed, active or retiring"},
            {RPCResult::Type::STR_HEX, "proposal", "Registration coinbase script"},
            ORIGIN,
            {RPCResult::Type::STR_HEX, "activation", "Deciding block hash or null", {}, /*skip_type_check=*/true},
            {RPCResult::Type::OBJ, "vote", "Open lifecycle vote or null", {
                {RPCResult::Type::STR, "action", "activate or retire"},
                ORIGIN,
                {RPCResult::Type::NUM, "approvals", "Acknowledgment count"},
                {RPCResult::Type::NUM, "lastvote", "Inclusive voting deadline"},
                {RPCResult::Type::STR_HEX, "ackscript", "Acknowledgment coinbase script"},
            }, /*skip_type_check=*/true},
            {RPCResult::Type::NUM, "vaultbalance", "Treasury balance in litoshis"},
            OutpointResult("outpoint"),
            {RPCResult::Type::ARR, "pending", "Pending proposals in admission order", {
                {RPCResult::Type::STR_HEX, "", "Bundle ID"},
            }},
            {RPCResult::Type::STR_HEX, "authorized", "Authorized bundle ID or null", {}, /*skip_type_check=*/true},
        }},
        RPCExamples{HelpExampleCli("getlip005registration", "\"id\" \"tip\"")},
        [](const RPCHelpMan&, const JSONRPCRequest& request) {
            const uint256 id = ParseID(request.params[0], "id");
            auto& chainman = EnsureAnyChainman(request.context);
            LOCK(cs_main);
            UniValue result = TipResult(chainman, &request.params[1]);
            const auto& reg = Registration(chainman, id);
            return RegistrationResult(std::move(result), reg);
        }};
}

bool PrivateBIP8Signet(const ChainstateManager& chainman)
{
    const auto& params = chainman.GetConsensus();
    return params.signet_blocks && chainman.GetParams().UseLIP007TestProfile() &&
           params.signet_challenge == ParseHex("0b4c49503030352d42495038");
}

RPCHelpMan getlip005signetanchors()
{
    return RPCHelpMan{"getlip005signetanchors",
        "Private BIP8 Signet only. Return the validated Litecoin ancestry through the specified active tip.",
        {TIP},
        RPCResult{RPCResult::Type::ARR, "", "Block hashes indexed by height, starting at genesis", {
            {RPCResult::Type::STR_HEX, "", "Litecoin block hash in display order"},
        }},
        RPCExamples{HelpExampleCli("getlip005signetanchors", "\"tip\"")},
        [](const RPCHelpMan&, const JSONRPCRequest& request) {
            auto& context = EnsureAnyNodeContext(request.context);
            auto& chainman = EnsureChainman(context);
            if (!PrivateBIP8Signet(chainman)) {
                throw JSONRPCError(RPC_METHOD_NOT_FOUND, "LIP005 anchors require private BIP8 Signet");
            }

            const CBlockIndex* tip;
            {
                LOCK(cs_main);
                TipResult(chainman, &request.params[0]);
                tip = chainman.ActiveTip();
                // Genesis skips script validation in ConnectBlock. Its exact hash is fixed by the network.
                const bool genesis = tip->nHeight == 0 && tip->GetBlockHash() == chainman.GetConsensus().hashGenesisBlock;
                if (chainman.ActiveChainstate().reliesOnAssumedValid() ||
                    !tip->IsValid(genesis ? BLOCK_VALID_TRANSACTIONS : BLOCK_VALID_SCRIPTS)) {
                    throw JSONRPCError(RPC_VERIFY_ERROR, "Fully validated Litecoin history required");
                }
            }
            // Block-index ancestry is immutable. Walk the pinned branch without
            // blocking validation and reject a tip change before returning it.
            std::vector<const CBlockIndex*> ancestry;
            ancestry.reserve(static_cast<size_t>(tip->nHeight) + 1);
            for (auto cursor = tip; cursor; cursor = cursor->pprev) ancestry.push_back(cursor);
            UniValue result{UniValue::VARR};
            for (auto it = ancestry.rbegin(); it != ancestry.rend(); ++it) {
                context.rpc_interruption_point();
                result.push_back((*it)->GetBlockHash().GetHex());
            }
            {
                LOCK(cs_main);
                TipResult(chainman, &request.params[0]);
            }
            return result;
        }};
}

CScript CheckedOpening(const Consensus::Params& params, const CBlockIndex& decision, const uint256& id,
                       const lip005::RegistrationState& reg)
{
    const auto* origin = decision.GetAncestor(reg.origin.height);
    const auto script = lip005::EncodeScript(reg.proposal);
    CBlock opening;
    if (!origin || origin->GetBlockHash() != reg.origin.block ||
        reg.origin.height + lip005::LIFECYCLE_WINDOW != reg.activation_height ||
        lip005::RegistrationId(params.hashGenesisBlock, reg.proposal.slot, reg.origin.block, reg.origin.index) != id ||
        !node::ReadBlockFromDisk(opening, origin, params) || opening.vtx.empty() ||
        reg.origin.index >= opening.vtx[0]->vout.size() || opening.vtx[0]->vout[reg.origin.index].scriptPubKey != script) {
        HistoryUnavailable();
    }
    return script;
}

// Export directly from this node's validated view. The consumer keeps its
// previous export to verify the disconnected prefix of a later RPC page.
UniValue DumpPrivateHistory(const JSONRPCRequest& request)
{
    auto& context = EnsureAnyNodeContext(request.context);
    auto& chainman = EnsureChainman(context);
    const auto& params = chainman.GetConsensus();
    if (!PrivateBIP8Signet(chainman)) {
        throw JSONRPCError(RPC_METHOD_NOT_FOUND, "LIP005 history export requires private BIP8 Signet");
    }
    const auto id = ParseID(request.params[0], "id");
    const auto activation = ParseHashV(request.params[1], "activation");
    UniValue result;
    const CBlockIndex* tip;
    const CBlockIndex* decision;
    std::shared_ptr<const lip005::Snapshot> snapshot;
    {
        LOCK(cs_main);
        result = TipResult(chainman, &request.params[2]);
        tip = chainman.ActiveTip();
        decision = chainman.m_blockman.LookupBlockIndex(activation);
        if (!decision || !decision->pprev || !chainman.ActiveChain().Contains(decision)) {
            throw JSONRPCError(RPC_VERIFY_ERROR, "Registration activation is not on the active chain");
        }
        if (chainman.ActiveChainstate().reliesOnAssumedValid() || !tip->IsValid(BLOCK_VALID_SCRIPTS)) {
            throw JSONRPCError(RPC_VERIFY_ERROR, "Fully validated Litecoin history required");
        }
        snapshot = chainman.ActiveChainstate().CoinsTip().GetLIP005Snapshot();
        if (!snapshot || !snapshot->Matches(params, tip->nHeight, tip->GetBlockHash())) HistoryUnavailable();
    }

    // Bypass the RPC page cache. Rewind checked undo through the decision
    // itself and replay it, even if the registration has since retired.
    auto state = HistoryStart(context, decision->pprev, /*use_cache=*/false);
    ConnectHistory(id, *decision, chainman, state);
    const auto found = state.registrations.find(id);
    if (found == state.registrations.end() || found->second.status != lip005::Status::ACTIVE ||
        found->second.activation != activation || found->second.activation_height != uint32_t(decision->nHeight) ||
        found->second.escrow != 0) {
        throw JSONRPCError(RPC_VERIFY_ERROR, "Block did not activate this LIP005 registration");
    }

    const auto& reg = found->second;
    const auto script = CheckedOpening(params, *decision, id, reg);

    UniValue header = result;
    header.pushKV("registration", HexStr(id));
    header.pushKV("genesis", params.hashGenesisBlock.GetHex());
    header.pushKV("challenge", HexStr(params.signet_challenge));
    header.pushKV("slot", reg.proposal.slot);
    header.pushKV("proposal", HexStr(script));
    auto source = OriginToJSON(reg.origin);
    source.pushKV("height", reg.origin.height);
    header.pushKV("origin", std::move(source));
    UniValue activated{UniValue::VOBJ};
    activated.pushKV("blockhash", activation.GetHex());
    activated.pushKV("height", decision->nHeight);
    header.pushKV("activation", std::move(activated));
    const auto record = snapshot->state.registrations.find(id);
    header.pushKV("record", record == snapshot->state.registrations.end() ? NullUniValue :
                            RegistrationResult(result, record->second));

    const auto& dir = EnsureAnyArgsman(request.context).GetDataDirNet();
    const fs::path path = dir / fs::u8path("lip005-" + HexStr(id) + ".jsonl");
    const fs::path tmp = dir / fs::u8path("lip005-" + GetRandHash().GetHex() + ".tmp");
    try {
        AutoFile file{fsbridge::fopen(tmp, "wb")};
        if (file.IsNull()) throw JSONRPCError(RPC_MISC_ERROR, "Cannot open private LIP005 export");
        const auto write = [&](const UniValue& row) { file.write(MakeByteSpan(row.write() + "\n")); };
        write(header);
        for (int height = decision->nHeight; height < tip->nHeight;) {
            context.rpc_interruption_point();
            write(ConnectHistory(id, *tip->GetAncestor(++height), chainman, state));
        }
        if ((HashWriter{} << state).GetHash() != (HashWriter{} << snapshot->state).GetHash()) HistoryUnavailable();
        if (!FileCommit(file.Get())) throw JSONRPCError(RPC_MISC_ERROR, "Cannot flush private LIP005 export");
        file.fclose();
        LOCK(cs_main);
        TipResult(chainman, &request.params[2]);
        if (!RenameOver(tmp, path)) throw JSONRPCError(RPC_MISC_ERROR, "Cannot publish private LIP005 export");
    } catch (...) {
        std::error_code ignored;
        fs::remove(tmp, ignored);
        throw;
    }
    result.pushKV("path", path.u8string());
    return result;
}

RPCHelpMan dumplip005history()
{
    return RPCHelpMan{"dumplip005history",
        "Private BIP8 Signet only. Replace lip005-<id>.jsonl in the network data directory.\n"
        "The first line identifies the registration at activation and its record at tip.\n"
        "Remaining lines are getlip005events connects after activation through tip.",
        {ID, {"activation", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Registration decision block hash"}, TIP},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            BESTBLOCK, HEIGHT, {RPCResult::Type::STR, "path", "Absolute path to the local export"},
        }},
        RPCExamples{HelpExampleCli("dumplip005history", "\"id\" \"activation\" \"tip\"")},
        [](const RPCHelpMan&, const JSONRPCRequest& request) { return DumpPrivateHistory(request); }};
}

// The slot 8 rehearsal checks provisional work only. LiteDrive validates
// the EVM state transitions and supplies the eligible branches to compare.
lip007::Bytes WorkBytes(const UniValue& value, size_t limit)
{
    if (!value.isStr() || value.get_str().size() > 2 * limit || !IsHex(value.get_str()) ||
        value.get_str().find_first_of("ABCDEF") != std::string::npos) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected bounded lowercase LIP007 EVM hex");
    }
    return ParseHex(value.get_str());
}

lip007::Bytes MinePrivateShare(const UniValue& mine, const lip007::Profile& profile,
                               const lip007::ChainTip& parent, const CBlockIndex& tip,
                               const lip007::ActiveReference& active, uint64_t now, size_t budget,
                               const node::NodeContext& context)
{
    const auto& txs = mine["transactions"];
    const auto mode = ToIntegral<unsigned int>(mine["mode"].getValStr());
    const auto time = ToIntegral<uint32_t>(mine["time"].getValStr());
    if (!mine.isObject() || mine.size() != (mine.exists("previous") ? 5U : 4U) ||
        !txs.isArray() || txs.size() > lip007::MAX_TRANSACTIONS ||
        !mine["mode"].isNum() || !mode || *mode > 1 || !mine["time"].isNum() || !time ||
        *time <= parent.time || *time > now + lip007::MAX_FUTURE_SECONDS) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid LIP007 EVM mining job");
    }
    lip007::Block block;
    auto& h = block.header;
    h.mode = *mode;
    h.registration = profile.registration;
    h.previous = parent.id;
    h.height = parent.height + 1;
    h.reference_height = tip.nHeight;
    h.reference = tip.GetBlockHash();
    h.time = *time;
    h.miner = ParseID(mine["miner"], "miner");
    const auto target = lip007::NextTarget(profile, parent);
    if (!target) throw JSONRPCError(RPC_VERIFY_ERROR, "Invalid LIP007 EVM target");
    h.target = *target;
    size_t remaining = budget;
    for (const auto& tx : txs.getValues()) {
        auto raw = WorkBytes(tx, std::min(remaining, lip007::MAX_TRANSACTION_BYTES));
        remaining -= raw.size();
        block.transactions.push_back(std::move(raw));
    }

    try {
        h.commitment = lip007::TransactionCommitment(block.transactions);
        if (h.mode == 1) {
            // A standalone Scrypt share, with the coinbase as the sole leaf.
            // This parent header is never submitted to the Litecoin chain.
            auto& proof = block.proof.emplace();
            CMutableTransaction coinbase;
            coinbase.vin.emplace_back();
            coinbase.vin[0].scriptSig = CScript{} << (tip.nHeight + 1) << OP_0;
            coinbase.vout.emplace_back(0, lip007::CommitmentScript(h));
            CVectorWriter{SER_NETWORK, SERIALIZE_TRANSACTION_NO_WITNESS, proof.coinbase, 0, coinbase};
            WriteLE32(proof.parent.data(), 0x20000000);
            std::copy(h.reference.begin(), h.reference.end(), proof.parent.begin() + 4);
            const auto root = Hash(proof.coinbase);
            std::copy(root.begin(), root.end(), proof.parent.begin() + 36);
            WriteLE32(proof.parent.data() + 68, *time);
            WriteLE32(proof.parent.data() + 72, tip.nBits);
        }
        if (lip007::EncodeBlock(block).size() > budget) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "LIP007 EVM replay byte limit exceeded");
        }
    } catch (const std::invalid_argument&) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid LIP007 EVM body");
    }

    lip007::ChainTip next;
    for (uint32_t nonce = 0; nonce < 8192; ++nonce) {
        if (nonce % 64 == 0) context.rpc_interruption_point();
        if (block.proof) WriteLE32(block.proof->parent.data() + 76, nonce);
        else h.nonce = nonce;
        if (lip007::CheckWork(block, profile, parent, active, now, next) == lip007::ProofStatus::VALID) {
            return lip007::EncodeBlock(block);
        }
    }
    throw JSONRPCError(RPC_VERIFY_ERROR, "LIP007 EVM test nonce limit reached");
}

// Once a slot is released, the last validated retiring registration is
// in the closing block's undo. Walk back only to that block, once for the
// whole proof set. A successor, even with the same genesis, has another ID.
struct ClosedRegistration {
    lip005::RegistrationState registration;
    uint32_t height;
};

ClosedRegistration FindClosure(node::NodeContext& context, const CBlockIndex& tip,
                               const uint256& id, lip005::State state)
{
    auto& chainman = EnsureChainman(context);
    for (auto* index = &tip; index->pprev && LIP005ActiveAfter(index->pprev, chainman); index = index->pprev) {
        context.rpc_interruption_point();
        auto undo = ReadHistoryUndo(chainman, *index);
        const auto removed = undo.removed.find(id);
        if (removed == undo.removed.end()) {
            if (!lip005::ApplyUndo(state, undo)) HistoryUnavailable();
            continue;
        }
        auto& reg = removed->second;
        if (reg.status != lip005::Status::RETIRING) break; // A failed activation never starts a chain.
        const auto* decision = index->pprev->GetAncestor(reg.activation_height);
        if (!decision || !reg.activation_height || decision->GetBlockHash() != reg.activation) HistoryUnavailable();
        CheckedOpening(chainman.GetConsensus(), *decision, id, reg);

        // Closure can include the last payout. Replay the entire block and
        // require the resulting state to match the view we just rewound to.
        const auto expected = (HashWriter{} << state).GetHash();
        if (!lip005::ApplyUndo(state, undo)) HistoryUnavailable();
        ConnectHistory(id, *index, chainman, state);
        if (state.registrations.count(id) || (HashWriter{} << state).GetHash() != expected) HistoryUnavailable();
        return {std::move(reg), uint32_t(index->nHeight)};
    }
    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unknown LIP005 registration");
}

UniValue PrivateEVMWork(const JSONRPCRequest& request)
{
    auto& context = EnsureAnyNodeContext(request.context);
    auto& chainman = EnsureChainman(context);
    if (!PrivateBIP8Signet(chainman)) {
        throw JSONRPCError(RPC_METHOD_NOT_FOUND, "LIP007 EVM work requires private BIP8 Signet");
    }

    // Accept an object from the test driver or its JSON text from litecoin-cli.
    const auto& arg = request.params[0];
    UniValue parsed;
    if (arg.isStr() && !parsed.read(arg.get_str())) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid EVM work JSON");
    const auto& job = arg.isStr() ? parsed : arg;
    const auto& blocks = job["blocks"];
    const bool mining = job.exists("mine");
    if (!job.isObject() || job.size() != 5U + mining + job.exists("activation") || !job["tip"].isStr() ||
        !blocks.isArray() || blocks.size() + mining > 256) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid LIP007 EVM work request");
    }

    const auto id = ParseID(job["registration"], "registration");
    const auto genesis = ParseID(job["genesis"], "genesis");
    const auto rules = ParseID(job["rules"], "rules");
    const CBlockIndex* tip;
    std::shared_ptr<const lip005::Snapshot> snapshot;
    {
        LOCK(cs_main);
        TipResult(chainman, &job["tip"]);
        tip = chainman.ActiveTip();
        if (!LIP005ActiveAfter(tip->pprev, chainman)) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unknown LIP005 registration");
        }
        snapshot = chainman.ActiveChainstate().CoinsTip().GetLIP005Snapshot();
        if (!snapshot || !snapshot->Matches(chainman.GetConsensus(), tip->nHeight, tip->GetBlockHash())) HistoryUnavailable();
    }
    const auto found = snapshot->state.registrations.find(id);
    std::optional<ClosedRegistration> closed;
    if (found == snapshot->state.registrations.end()) closed = FindClosure(context, *tip, id, snapshot->state);
    const auto& reg = closed ? closed->registration : found->second;
    const auto& p = reg.proposal;
    if (reg.status == lip005::Status::PROPOSED || p.slot != 8 || p.name != "LiteDrive EVM" ||
        p.algorithm != 1 || !p.aux || p.genesis != genesis || p.rules != rules ||
        !reg.activation_height || reg.activation_height > uint32_t(tip->nHeight) ||
        tip->GetAncestor(reg.activation_height)->GetBlockHash() != reg.activation) {
        throw JSONRPCError(RPC_VERIFY_ERROR, "Expected active LiteDrive EVM registration");
    }
    if (job.exists("activation") && ParseHashV(job["activation"], "activation") != reg.activation) {
        throw JSONRPCError(RPC_VERIFY_ERROR, "LiteDrive EVM activation mismatch");
    }
    lip007::ChainTip best{genesis, 0, reg.activation_height, reg.activation, 0, {}, 0, 0};
    const auto check_body = [&](uint32_t reference, bool empty) {
        if (closed && reference >= closed->height && !empty) {
            throw JSONRPCError(RPC_VERIFY_ERROR, "Closed LiteDrive EVM registration requires empty blocks");
        }
    };

    // Check the captured branch without holding cs_main over proof validation.
    const lip007::ActiveReference active = [tip](uint32_t height, const uint256& hash) {
        return height <= uint32_t(tip->nHeight) && tip->GetAncestor(height)->GetBlockHash() == hash;
    };
    const auto limit = uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    const lip007::Profile profile{id, 1, true, limit, limit, 42, 60};
    const uint64_t now = GetTime();
    struct ProofTip {
        lip007::ChainTip tip;
        bool deferred;
    };
    std::map<uint256, ProofTip> tips{{genesis, {best, false}}};
    UniValue deferred{UniValue::VARR};
    size_t budget = lip007::MAX_BLOCK_BYTES;
    const auto accept = [&](const lip007::Bytes& raw) {
        context.rpc_interruption_point();
        const auto block = lip007::DecodeBlock(raw);
        if (!block || block->header.fees != 0 || lip007::EncodeBlock(*block) != raw) {
            throw JSONRPCError(RPC_VERIFY_ERROR, "Invalid LIP007 EVM block");
        }
        const auto& h = block->header;
        const auto parent = tips.find(h.previous);
        if (parent == tips.end()) throw JSONRPCError(RPC_VERIFY_ERROR, "Invalid LIP007 EVM work");
        // Closure on this branch says nothing about a displaced reference.
        if (active(h.reference_height, h.reference)) check_body(h.reference_height, block->transactions.empty());

        lip007::ChainTip next;
        const auto& prior = parent->second;
        const auto status = lip007::CheckWork(*block, profile, prior.tip, active, now, next);
        const bool pending = prior.deferred || status == lip007::ProofStatus::DEFERRED;
        if (status == lip007::ProofStatus::DEFERRED) {
            // CheckWork defers before testing the proof. Check the intrinsic
            // work and derive the retarget context for descendants separately.
            // Only the original result can qualify a branch for selection.
            const auto intrinsic = [](uint32_t, const uint256&) { return true; };
            if (lip007::CheckWork(*block, profile, prior.tip, intrinsic, std::max(now, h.time), next) !=
                lip007::ProofStatus::VALID) {
                throw JSONRPCError(RPC_VERIFY_ERROR, "Invalid LIP007 EVM work");
            }
        }
        if (status == lip007::ProofStatus::INVALID || !tips.emplace(next.id, ProofTip{next, pending}).second) {
            throw JSONRPCError(RPC_VERIFY_ERROR, "Invalid LIP007 EVM work");
        }
        budget -= raw.size();
        if (pending) {
            deferred.push_back(HexStr(next.id));
        } else if (lip007::BetterTip(next, best)) {
            best = next;
        }
        return next.id;
    };
    for (const auto& entry : blocks.getValues()) accept(WorkBytes(entry, budget));

    UniValue result{UniValue::VOBJ};
    if (mining) {
        const auto& mine = job["mine"];
        if (mine["transactions"].isArray()) check_body(tip->nHeight, mine["transactions"].empty());
        const auto parent = tips.find(mine.exists("previous") ? ParseID(mine["previous"], "previous") : best.id);
        if (parent == tips.end()) throw JSONRPCError(RPC_VERIFY_ERROR, "Unknown LIP007 EVM parent");
        if (parent->second.deferred) throw JSONRPCError(RPC_VERIFY_ERROR, "Cannot mine on deferred LIP007 EVM work");
        const auto raw = MinePrivateShare(mine, profile, parent->second.tip, *tip, active, now, budget, context);
        result.pushKV("mined", HexStr(accept(raw)));
        result.pushKV("block", HexStr(raw));
    }
    result.pushKV("id", HexStr(best.id));
    result.pushKV("height", best.height);
    result.pushKV("chainwork", best.chainwork.str());
    result.pushKV("deferred", std::move(deferred));
    result.pushKV("now", now);
    LOCK(cs_main);
    TipResult(chainman, &job["tip"]);
    return result;
}

RPCHelpMan testlip007evmwork()
{
    return RPCHelpMan{"testlip007evmwork",
        "Private BIP8 Signet only. Replay provisional slot 8 proofs without storing blocks or validating EVM execution.",
        {{"evmwork", RPCArg::Type::STR, RPCArg::Optional::NO,
          "JSON object or JSON text with registration, genesis, rules, tip, parent-first blocks, optional activation "
          "and optional mine (mode, miner, time, transactions and optional previous). Tip and activation use display order. "
          "Blocks referencing closure or later must be empty."}},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "id", "Best provisional ID in wire order"},
            {RPCResult::Type::NUM, "height", "Height of the best provisional branch"},
            {RPCResult::Type::STR, "chainwork", "Cumulative work in decimal"},
            {RPCResult::Type::ARR, "deferred", "Future or displaced blocks and descendants in input order", {
                {RPCResult::Type::STR_HEX, "", "Provisional block ID in wire order"},
            }},
            {RPCResult::Type::NUM, "now", "Node time in Unix seconds used for this proof check"},
            {RPCResult::Type::STR_HEX, "mined", true, "New ID in wire order"},
            {RPCResult::Type::STR_HEX, "block", true, "Canonical new LIP007 block"},
        }},
        RPCExamples{HelpExampleCli("testlip007evmwork", "'{...}'")},
        [](const RPCHelpMan&, const JSONRPCRequest& request) { return PrivateEVMWork(request); }};
}

RPCHelpMan getlip005bundle()
{
    return RPCHelpMan{"getlip005bundle",
        "Return a pending or authorized withdrawal proposal at the specified tip.",
        {ID, BUNDLE, TIP},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            BESTBLOCK, HEIGHT,
            {RPCResult::Type::STR_HEX, "proposal", "Bundle coinbase script containing the ordered requests"},
            ORIGIN,
            {RPCResult::Type::NUM, "heightproposed", "Proposal height"},
            {RPCResult::Type::NUM, "score", "Current score"},
            {RPCResult::Type::NUM, "lastvote", "Inclusive voting deadline"},
            {RPCResult::Type::NUM, "approvedheight", "Approval height or null", {}, /*skip_type_check=*/true},
            {RPCResult::Type::NUM, "lastpayout", "Inclusive payout deadline or null", {}, /*skip_type_check=*/true},
            {RPCResult::Type::NUM, "payout", "Total payout in litoshis"},
            {RPCResult::Type::NUM, "fee", "Total Litecoin miner fee in litoshis"},
        }},
        RPCExamples{HelpExampleCli("getlip005bundle", "\"id\" \"bundle\" \"tip\"")},
        [](const RPCHelpMan&, const JSONRPCRequest& request) {
            const uint256 id = ParseID(request.params[0], "id");
            const uint256 bundle_id = ParseID(request.params[1], "bundle");
            auto& chainman = EnsureAnyChainman(request.context);
            LOCK(cs_main);
            UniValue result = TipResult(chainman, &request.params[2]);
            const auto& bundle = LiveBundle(Registration(chainman, id), bundle_id);
            result.pushKV("proposal", HexStr(lip005::EncodeScript(*bundle.payload)));
            result.pushKV("origin", OriginToJSON(bundle.origin));
            result.pushKV("heightproposed", bundle.origin.height);
            result.pushKV("score", bundle.score);
            result.pushKV("lastvote", bundle.origin.height + lip005::VOTING_WINDOW);
            result.pushKV("approvedheight", bundle.approved_height ? UniValue{bundle.approved_height} : NullUniValue);
            result.pushKV("lastpayout", bundle.approved_height ? UniValue{bundle.approved_height + lip005::PAYOUT_WINDOW} : NullUniValue);
            result.pushKV("payout", bundle.payload->payout);
            result.pushKV("fee", bundle.payload->fee);
            return result;
        }};
}

RPCHelpMan getlip005request()
{
    return RPCHelpMan{"getlip005request",
        "Return coverage by live bundles or a retained closure. This cannot prove a sidechain reservation or consent.",
        {ID, {"request", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Request ID in wire order"}, TIP},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            BESTBLOCK, HEIGHT,
            {RPCResult::Type::STR, "status", "covered, closed or unknown"},
            {RPCResult::Type::ARR, "bundles", "Live proposals covering this request", {
                {RPCResult::Type::STR_HEX, "", "Bundle ID"},
            }},
            {RPCResult::Type::NUM, "lastadmission", "Inclusive admission deadline or null", {}, /*skip_type_check=*/true},
        }},
        RPCExamples{HelpExampleCli("getlip005request", "\"id\" \"request\" \"tip\"")},
        [](const RPCHelpMan&, const JSONRPCRequest& request) {
            const uint256 id = ParseID(request.params[0], "id");
            const uint256 request_id = ParseID(request.params[1], "request");
            auto& chainman = EnsureAnyChainman(request.context);
            LOCK(cs_main);
            UniValue result = TipResult(chainman, &request.params[2]);
            const auto& reg = Registration(chainman, id);
            UniValue bundles{UniValue::VARR};
            UniValue deadline;
            auto collect = [&](const lip005::BundleState& bundle) {
                for (const auto& entry : bundle.payload->entries) {
                    if (entry.id == request_id) {
                        bundles.push_back(HexStr(bundle.id));
                        deadline = entry.terms.reference + lip005::ADMISSION_WINDOW;
                        break;
                    }
                }
            };
            for (const auto& bundle : reg.pending) collect(bundle);
            if (reg.authorized) collect(*reg.authorized);
            if (bundles.empty()) {
                for (const auto& [height, requests] : reg.closed) {
                    if (requests.count(request_id)) {
                        deadline = height;
                        break;
                    }
                }
            }
            result.pushKV("status", !bundles.empty() ? "covered" : deadline.isNull() ? "unknown" : "closed");
            result.pushKV("bundles", std::move(bundles));
            result.pushKV("lastadmission", std::move(deadline));
            return result;
        }};
}

RPCResult BuilderResult(const std::string& description)
{
    return {RPCResult::Type::OBJ, "", "", {
        BESTBLOCK, HEIGHT,
        {RPCResult::Type::STR_HEX, "hex", description},
        OutpointResult("vaultinput"),
        {RPCResult::Type::NUM, "vaultbalanceafter", "Resulting balance in litoshis"},
        {RPCResult::Type::NUM, "fee", "Litecoin miner fee in litoshis"},
    }};
}

CAmount ParseLitoshis(const UniValue& value, const std::string& name)
{
    const auto amount = ToIntegral<CAmount>(value.getValStr());
    if (!value.isNum() || !amount || !MoneyRange(*amount)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, name + " must be an integer number of litoshis in range");
    }
    return *amount;
}

std::vector<COutPoint> ParseFunding(const UniValue& inputs)
{
    if (!inputs.isArray() || inputs.empty() || inputs.size() > 16) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Provide 1 to 16 funding inputs");
    }
    std::set<COutPoint> seen;
    std::vector<COutPoint> funding;
    for (const auto& input : inputs.getValues()) {
        if (!input.isObject() || input.size() != 2 || !input["txid"].isStr() || !input["vout"].isNum()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Each funding input must have a txid and a vout");
        }
        const auto index = ToIntegral<uint32_t>(input["vout"].getValStr());
        if (!index) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid funding output index");
        const COutPoint outpoint{ParseHashV(input["txid"], "txid"), *index};
        if (outpoint.IsNull() || !seen.insert(outpoint).second) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Funding inputs must be non-null and distinct");
        }
        funding.push_back(outpoint);
    }
    return funding;
}

bool NativeV0(const CScript& script)
{
    int version;
    std::vector<unsigned char> program;
    return script.IsWitnessProgram(version, program) && version == 0 && (program.size() == 20 || program.size() == 32);
}

CScript ParseChange(const UniValue& change)
{
    if (change.isNull()) return {};
    if (!change.isStr() || (change.get_str().size() != 44 && change.get_str().size() != 68) || !IsHex(change.get_str())) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid change script hex");
    }
    const auto bytes = ParseHex(change.get_str());
    CScript script{bytes.begin(), bytes.end()};
    if (!NativeV0(script)) throw JSONRPCError(RPC_INVALID_PARAMETER, "Change must use native P2WPKH or P2WSH");
    return script;
}

// Check the confirmed UTXO amounts and maturity for the next block. No wallet
// or mempool view is consulted and no inputs are reserved.
void AddTransaction(UniValue& result, ChainstateManager& chainman, const CMutableTransaction& tx,
                    const lip005::RegistrationState& reg, CAmount escrow_after, CAmount fee) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    const CTransaction transaction{tx};
    const auto& coins = chainman.ActiveChainstate().CoinsTip();
    TxValidationState state;
    CAmount actual_fee{0};
    if (!Consensus::CheckTxInputs(transaction, state, coins, chainman.ActiveHeight() + 1, actual_fee) || actual_fee != fee) {
        throw JSONRPCError(RPC_VERIFY_ERROR, "Unavailable or immature LIP005 transaction inputs");
    }
    result.pushKV("hex", EncodeHexTx(transaction, SERIALIZE_TRANSACTION_NO_WITNESS));
    result.pushKV("vaultinput", EscrowToJSON(reg.outpoint));
    result.pushKV("vaultbalanceafter", escrow_after);
    result.pushKV("fee", fee);
}

RPCHelpMan createlip005deposit()
{
    return RPCHelpMan{"createlip005deposit",
        "Build a stripped unsigned deposit using confirmed inputs. This does not reserve, sign or submit it.",
        {
            ID, TIP,
            {"recipient", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Nonzero 32-byte sidechain recipient program"},
            {"amount", RPCArg::Type::NUM, RPCArg::Optional::NO, "Positive net deposit in litoshis"},
            {"inputs", RPCArg::Type::ARR, RPCArg::Optional::NO, "1 to 16 distinct native P2WPKH or P2WSH funding inputs", {
                {"", RPCArg::Type::OBJ, RPCArg::Optional::NO, "", {
                    {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Litecoin transaction ID"},
                    {"vout", RPCArg::Type::NUM, RPCArg::Optional::NO, "Output index"},
                }},
            }},
            {"fee", RPCArg::Type::NUM, RPCArg::Optional::NO, "Exact nonnegative fee in litoshis"},
            {"change", RPCArg::Type::STR_HEX, RPCArg::Default{UniValue::VNULL}, "Native v0 change script, or null for exact funding"},
        },
        BuilderResult("Unsigned transaction without a witness marker or flag"),
        RPCExamples{HelpExampleCli("createlip005deposit", "\"id\" \"tip\" \"recipient\" 100000 '[{\"txid\":\"txid\",\"vout\":0}]' 1000")},
        [](const RPCHelpMan&, const JSONRPCRequest& request) {
            const uint256 id = ParseID(request.params[0], "id");
            const uint256 recipient = ParseID(request.params[2], "recipient");
            if (recipient.IsNull()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid zero recipient");
            const CAmount amount = ParseLitoshis(request.params[3], "amount");
            if (!amount) throw JSONRPCError(RPC_INVALID_PARAMETER, "Deposit amount must be positive");
            const auto funding = ParseFunding(request.params[4]);
            const CAmount fee = ParseLitoshis(request.params[5], "fee");
            if (!MoneyRange(amount + fee)) throw JSONRPCError(RPC_INVALID_PARAMETER, "Deposit plus fee out of range");
            const CScript change = ParseChange(request.params[6]);

            auto& chainman = EnsureAnyChainman(request.context);
            LOCK(cs_main);
            UniValue result = TipResult(chainman, &request.params[1]);
            const auto& reg = Registration(chainman, id);
            if (reg.status != lip005::Status::ACTIVE) {
                throw JSONRPCError(RPC_VERIFY_ERROR, "Registration is not accepting deposits");
            }
            const auto& coins = chainman.ActiveChainstate().CoinsTip();
            CMutableTransaction tx;
            tx.nVersion = 2;
            if (!reg.outpoint.IsNull()) tx.vin.emplace_back(reg.outpoint);
            CAmount total{0};
            for (const auto& outpoint : funding) {
                const auto& coin = coins.AccessCoin(outpoint);
                if (coin.IsSpent() || !NativeV0(coin.out.scriptPubKey)) {
                    throw JSONRPCError(RPC_VERIFY_ERROR, "Funding requires unspent native P2WPKH or P2WSH outputs");
                }
                total += coin.out.nValue;
                if (!MoneyRange(total + reg.escrow)) throw JSONRPCError(RPC_INVALID_PARAMETER, "Input total out of range");
                tx.vin.emplace_back(outpoint);
            }
            const CAmount remainder = total - amount - fee;
            if (remainder < 0) throw JSONRPCError(RPC_VERIFY_ERROR, "Insufficient funding");
            if (change.empty() != (remainder == 0)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Supply a change script exactly when the remainder is positive");
            }
            const CAmount after = reg.escrow + amount;
            tx.vout.emplace_back(after, lip005::TreasuryScript(id));
            tx.vout.emplace_back(0, lip005::EncodeScript(lip005::Deposit{id, recipient}));
            if (remainder) tx.vout.emplace_back(remainder, change);
            AddTransaction(result, chainman, tx, reg, after, fee);
            return result;
        }};
}

RPCHelpMan createlip005payout()
{
    return RPCHelpMan{"createlip005payout",
        "Build the authorized settlement against the current treasury without submitting it.",
        {ID, BUNDLE, TIP},
        BuilderResult("Complete settlement transaction"),
        RPCExamples{HelpExampleCli("createlip005payout", "\"id\" \"bundle\" \"tip\"")},
        [](const RPCHelpMan&, const JSONRPCRequest& request) {
            const uint256 id = ParseID(request.params[0], "id");
            const uint256 bundle_id = ParseID(request.params[1], "bundle");
            auto& chainman = EnsureAnyChainman(request.context);
            LOCK(cs_main);
            UniValue result = TipResult(chainman, &request.params[2]);
            const auto& reg = Registration(chainman, id);
            const auto& bundle = LiveBundle(reg, bundle_id);
            const auto tx = lip005::CreatePayout(id, reg, chainman.ActiveHeight() + 1);
            if (!bundle.approved_height || !tx) {
                throw JSONRPCError(RPC_VERIFY_ERROR, "Bundle is not payable in the next block");
            }
            const auto& payload = *bundle.payload;
            AddTransaction(result, chainman, *tx, reg, reg.escrow - payload.payout - payload.fee, payload.fee);
            return result;
        }};
}

} // namespace

void RequireLIP005Ready(Chainstate& chainstate)
{
    switch (chainstate.GetLIP005Readiness()) {
    case LIP005Readiness::READY: return;
    case LIP005Readiness::RECOVERING:
        throw JSONRPCError(RPC_IN_WARMUP, "LIP005 chainstate not ready");
    case LIP005Readiness::DATABASE_ERROR:
        throw JSONRPCError(RPC_DATABASE_ERROR, node::fPruneMode ?
            "LIP005 chainstate unavailable, rebuild with -reindex and redownload missing blocks" :
            "LIP005 chainstate unavailable, rebuild with -reindex-chainstate");
    }
    assert(false);
}

node::LIP005Job ParseLIP005Job(const UniValue& value, bool proposal)
{
    const bool extra_weight = !proposal && value.exists("extraweight");
    if (!value.isObject() || value.size() != (extra_weight ? 4U : 3U) || !value["tip"].isStr() ||
        !value["scripts"].isArray() || !value["payouts"].isArray() || value["payouts"].size() > 256) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid lip005 job, expected tip, scripts and payouts");
    }
    node::LIP005Job job;
    job.tip = ParseHashV(value["tip"], "lip005 tip");
    if (extra_weight) {
        const auto weight = ToIntegral<uint32_t>(value["extraweight"].getValStr());
        if (!value["extraweight"].isNum() || !weight) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid lip005 extraweight");
        job.extra_weight = *weight;
    }

    size_t remaining = lip005::MAX_COINBASE_BYTES;
    for (const auto& script : value["scripts"].getValues()) {
        if (!script.isStr() || script.get_str().size() > 2 * (lip005::MAX_MESSAGE_SIZE + 4) ||
            script.get_str().size() > 2 * remaining || !IsHex(script.get_str()) ||
            script.get_str().find_first_of("ABCDEF") != std::string::npos) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Malformed or over-limit lip005 script");
        }
        const auto bytes = ParseHex(script.get_str());
        remaining -= bytes.size();
        job.scripts.emplace_back(bytes.begin(), bytes.end());
        const auto message = lip005::DecodeScript(job.scripts.back());
        if (!message || std::holds_alternative<lip005::Deposit>(*message)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid lip005 coinbase instruction");
        }
    }

    std::set<uint256> registrations;
    for (const auto& payout : value["payouts"].getValues()) {
        if (!payout.isObject() || payout.size() != (proposal ? 3U : 2U) || (proposal && !payout["txid"].isStr())) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Malformed lip005 payout");
        }
        node::LIP005Payout item{ParseID(payout["id"], "id"), ParseID(payout["bundle"], "bundle"), std::nullopt};
        if (!registrations.insert(item.id).second) throw JSONRPCError(RPC_INVALID_PARAMETER, "Duplicate lip005 payout");
        if (proposal) item.txid = ParseHashV(payout["txid"], "txid");
        job.payouts.push_back(item);
    }
    return job;
}

void RegisterLIP005RPCCommands(CRPCTable& table)
{
    static const CRPCCommand commands[]{
        {"blockchain", &getlip005info},
        {"blockchain", &getlip005events},
        {"hidden", &getlip005signetanchors},
        {"hidden", &dumplip005history},
        {"hidden", &testlip007evmwork},
        {"blockchain", &getlip005registration},
        {"blockchain", &getlip005bundle},
        {"blockchain", &getlip005request},
        {"rawtransactions", &createlip005deposit},
        {"rawtransactions", &createlip005payout},
    };
    for (const auto& command : commands) table.appendCommand(command.name, &command);
}
