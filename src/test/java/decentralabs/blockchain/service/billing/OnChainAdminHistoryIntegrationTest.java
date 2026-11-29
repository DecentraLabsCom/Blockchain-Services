package decentralabs.blockchain.service.billing;

import decentralabs.blockchain.service.health.LabMetadataService;
import java.io.IOException;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;
import org.web3j.crypto.Hash;
import org.web3j.protocol.Web3j;
import org.web3j.protocol.Web3jService;
import org.web3j.protocol.core.Request;
import org.web3j.protocol.core.methods.request.EthFilter;
import org.web3j.protocol.core.methods.response.EthBlock;
import org.web3j.protocol.core.methods.response.EthBlockNumber;
import org.web3j.protocol.core.methods.response.EthLog;
import org.web3j.protocol.core.methods.response.EthTransaction;
import org.web3j.protocol.core.methods.response.Transaction;
import org.web3j.utils.Numeric;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class OnChainAdminHistoryIntegrationTest {
    private static final String CONTRACT = "0x" + "ab".repeat(20);
    private static final String PROVIDER = "0x" + "12".repeat(20);
    private static final String OTHER_PROVIDER = "0x" + "34".repeat(20);
    private static final String PAYOUT = Hash.sha3String("ProviderPayoutRequested(address,uint256,uint256,uint256)");
    private static final String TRANSITION = Hash.sha3String(
        "ProviderReceivableLifecycleTransition(address,uint256,uint256,uint256,uint256,bytes32)"
    );
    private static final String ADJUSTED = Hash.sha3String("CreditLotAdjusted(address,int256,uint256,bytes32)");
    private static final String BACKEND_AUTHORIZED = Hash.sha3String("BackendAuthorized(address,address)");
    private static final String BACKEND_REVOKED = Hash.sha3String("BackendRevoked(address,address)");
    private static final String USER_LIMIT_UPDATED = Hash.sha3String("InstitutionalUserLimitUpdated(address,uint256)");
    private static final String SPENDING_PERIOD_UPDATED = Hash.sha3String("InstitutionalSpendingPeriodUpdated(address,uint256)");
    private static final String SPENDING_PERIOD_RESET = Hash.sha3String("InstitutionalSpendingPeriodReset(address,uint256)");
    private static final String CREDIT_LOT_MINTED = Hash.sha3String("CreditLotMinted(address,uint256,uint256,uint256,bytes32,uint48)");

    @Test
    void recentHistoryDeduplicatesPayoutsAndAttributesCreditAdjustmentsToTheirSender() throws Exception {
        Web3jService rpc = mock(Web3jService.class);
        LabMetadataService metadata = mock(LabMetadataService.class);
        OnChainAdminTransactionService history = new OnChainAdminTransactionService(Web3j.build(rpc), metadata);
        ReflectionTestUtils.setField(history, "contractAddress", CONTRACT);
        ReflectionTestUtils.setField(history, "lookbackBlocks", 100);
        ReflectionTestUtils.setField(history, "cacheTtlMs", Long.MAX_VALUE);
        ReflectionTestUtils.setField(history, "cacheMaxPerProvider", 20);
        when(metadata.getLabDisplayNameForLab(BigInteger.TWO)).thenReturn("Controls");

        EthBlockNumber head = new EthBlockNumber();
        head.setResult("0x10");
        when(rpc.send(any(Request.class), eq(EthBlockNumber.class))).thenReturn(head);
        EthBlock block = new EthBlock();
        EthBlock.Block blockBody = new EthBlock.Block();
        blockBody.setTimestamp("0x65");
        block.setResult(blockBody);
        when(rpc.send(any(Request.class), eq(EthBlock.class))).thenReturn(block);
        when(rpc.send(any(Request.class), eq(EthTransaction.class))).thenAnswer(call -> {
            Request<?, ?> request = call.getArgument(0);
            Transaction tx = new Transaction();
            tx.setFrom(word(2).equals(request.getParams().getFirst()) ? PROVIDER : OTHER_PROVIDER);
            EthTransaction reply = new EthTransaction();
            reply.setResult(tx);
            return reply;
        });

        var filters = new ArrayList<EthFilter>();
        when(rpc.send(any(Request.class), eq(EthLog.class))).thenAnswer(call -> {
            Request<?, ?> request = call.getArgument(0);
            EthFilter filter = (EthFilter) request.getParams().getFirst();
            filters.add(filter);
            Object signature = filter.getTopics().getFirst().getValue();
            EthLog reply = new EthLog();
            if (PAYOUT.equals(signature)) {
                reply.setResult(List.of(log(1, 1, PAYOUT, words(30_000_000, 2), addressTopic(PROVIDER), word(2))));
            } else if (TRANSITION.equals(signature)) {
                reply.setResult(List.of(log(1, 2, TRANSITION, words(2, 30_000_000, 0),
                    addressTopic(PROVIDER), word(2), word(1))));
            } else if (ADJUSTED.equals(signature)) {
                String reduction = Numeric.toHexStringWithPrefixZeroPadded(
                    BigInteger.ONE.shiftLeft(256).subtract(BigInteger.valueOf(20_000_000)), 64
                ) + Numeric.cleanHexPrefix(word(0));
                reply.setResult(List.of(
                    log(2, 3, ADJUSTED, reduction, addressTopic(OTHER_PROVIDER), word(0)),
                    log(3, 4, ADJUSTED, words(10_000_000, 0), addressTopic(OTHER_PROVIDER), word(0))
                ));
            } else {
                reply.setResult(List.of());
            }
            return reply;
        });

        var records = history.getRecentTransactions(PROVIDER, 20);
        assertThat(records).containsExactly(
            new InstitutionalAnalyticsService.TransactionRecord(word(2), "ADJUST_SERVICE_CREDITS",
                "Reduced service credits for " + OTHER_PROVIDER, "2 credits", 101_000, "confirmed"),
            new InstitutionalAnalyticsService.TransactionRecord(word(1), "COLLECT_LAB_PAYOUT",
                "Request provider payout for Controls (2 reservations processed)", "3 credits", 101_000, "confirmed")
        );
        assertThat(filters).hasSize(9);
        verify(rpc, times(1)).send(any(Request.class), eq(EthBlock.class));

        assertThat(history.getRecentTransactions(PROVIDER.toUpperCase(Locale.ROOT), 1))
            .containsExactly(records.getFirst());
        assertThat(filters).hasSize(9);
    }

    @Test
    void unavailableChainReturnsAnEmptyHistoryWhenNoCachedResultExists() throws Exception {
        Web3jService rpc = mock(Web3jService.class);
        when(rpc.send(any(Request.class), eq(EthBlockNumber.class))).thenThrow(new IOException("node unavailable"));
        OnChainAdminTransactionService history = new OnChainAdminTransactionService(
            Web3j.build(rpc), mock(LabMetadataService.class)
        );
        ReflectionTestUtils.setField(history, "contractAddress", CONTRACT);
        assertThat(history.getRecentTransactions(PROVIDER, 5)).isEmpty();
    }

    @Test
    void recentHistoryProjectsInstitutionalAdministrationAndCreditIssuanceEvents() throws Exception {
        Web3jService rpc = mock(Web3jService.class);
        OnChainAdminTransactionService history = new OnChainAdminTransactionService(
            Web3j.build(rpc), mock(LabMetadataService.class)
        );
        ReflectionTestUtils.setField(history, "contractAddress", CONTRACT);
        ReflectionTestUtils.setField(history, "lookbackBlocks", 100);
        ReflectionTestUtils.setField(history, "cacheTtlMs", Long.MAX_VALUE);
        ReflectionTestUtils.setField(history, "cacheMaxPerProvider", 20);

        EthBlockNumber head = new EthBlockNumber();
        head.setResult("0x10");
        when(rpc.send(any(Request.class), eq(EthBlockNumber.class))).thenReturn(head);
        EthBlock block = new EthBlock();
        EthBlock.Block blockBody = new EthBlock.Block();
        blockBody.setTimestamp("0x65");
        block.setResult(blockBody);
        when(rpc.send(any(Request.class), eq(EthBlock.class))).thenReturn(block);
        when(rpc.send(any(Request.class), eq(EthTransaction.class))).thenAnswer(call -> {
            Transaction tx = new Transaction();
            tx.setFrom(PROVIDER);
            EthTransaction reply = new EthTransaction();
            reply.setResult(tx);
            return reply;
        });
        when(rpc.send(any(Request.class), eq(EthLog.class))).thenAnswer(call -> {
            Request<?, ?> request = call.getArgument(0);
            EthFilter filter = (EthFilter) request.getParams().getFirst();
            String signature = (String) filter.getTopics().getFirst().getValue();
            EthLog reply = new EthLog();
            if (BACKEND_AUTHORIZED.equals(signature)) {
                reply.setResult(List.of(log(1, 1, signature, "0x", addressTopic(PROVIDER), addressTopic(OTHER_PROVIDER))));
            } else if (BACKEND_REVOKED.equals(signature)) {
                reply.setResult(List.of(log(2, 2, signature, "0x", addressTopic(PROVIDER), addressTopic(OTHER_PROVIDER))));
            } else if (USER_LIMIT_UPDATED.equals(signature)) {
                reply.setResult(List.of(log(3, 3, signature, words(25_000_000), addressTopic(PROVIDER))));
            } else if (SPENDING_PERIOD_UPDATED.equals(signature)) {
                reply.setResult(List.of(log(4, 4, signature, words(604_800), addressTopic(PROVIDER))));
            } else if (SPENDING_PERIOD_RESET.equals(signature)) {
                reply.setResult(List.of(log(5, 5, signature, words(0), addressTopic(PROVIDER))));
            } else if (CREDIT_LOT_MINTED.equals(signature)) {
                reply.setResult(List.of(log(6, 6, signature, words(15_000_000, 1_800_000_000, 1, 123),
                    addressTopic(PROVIDER), word(7))));
            } else {
                reply.setResult(List.of());
            }
            return reply;
        });

        var records = history.getRecentTransactions(PROVIDER, 20);

        List<String> recordTypes = new ArrayList<>(records.size());
        List<Long> recordTimestamps = new ArrayList<>(records.size());
        for (var record : records) {
            recordTypes.add(record.getType());
            recordTimestamps.add(record.getTimestamp());
        }
        assertThat(recordTypes).containsExactly(
            "ISSUE_SERVICE_CREDITS",
            "RESET_SPENDING_PERIOD",
            "SET_SPENDING_PERIOD",
            "SET_USER_LIMIT",
            "REVOKE_BACKEND",
            "AUTHORIZE_BACKEND"
        );
        assertThat(recordTimestamps).containsOnly(101_000L);
        assertThat(history.getRecentTransactions(PROVIDER, 2)).containsExactlyElementsOf(records.subList(0, 2));
    }

    private static EthLog.LogObject log(long tx, long index, String signature, String data, String... indexed) {
        EthLog.LogObject entry = new EthLog.LogObject();
        entry.setTransactionHash(word(tx));
        entry.setBlockHash(word(256));
        entry.setBlockNumber("0x10");
        entry.setLogIndex(Numeric.encodeQuantity(BigInteger.valueOf(index)));
        entry.setData(data);
        List<String> topics = new ArrayList<>();
        topics.add(signature);
        topics.addAll(List.of(indexed));
        entry.setTopics(topics);
        return entry;
    }

    private static String addressTopic(String address) {
        return Numeric.toHexStringWithPrefixZeroPadded(Numeric.toBigInt(address), 64);
    }

    private static String word(long value) {
        return Numeric.toHexStringWithPrefixZeroPadded(BigInteger.valueOf(value), 64);
    }

    private static String words(long... values) {
        StringBuilder result = new StringBuilder("0x");
        for (long value : values) result.append(Numeric.cleanHexPrefix(word(value)));
        return result.toString();
    }
}
