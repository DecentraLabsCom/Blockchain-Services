package decentralabs.blockchain.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ScheduledExecutorService;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabase;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabaseBuilder;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabaseType;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;
import org.springframework.test.util.ReflectionTestUtils;
import org.web3j.abi.EventEncoder;
import org.web3j.abi.datatypes.Event;
import org.web3j.protocol.Web3j;
import org.web3j.protocol.Web3jService;
import org.web3j.protocol.core.Request;
import org.web3j.protocol.core.methods.request.EthFilter;
import org.web3j.protocol.core.methods.response.EthBlock;
import org.web3j.protocol.core.methods.response.EthBlockNumber;
import org.web3j.protocol.core.methods.response.EthChainId;
import org.web3j.protocol.core.methods.response.EthLog;
import org.web3j.protocol.core.methods.response.Log;
import org.web3j.utils.Numeric;

class ContractEventJournalRecoveryIntegrationTest {
    private static final String CONTRACT = "0x" + "ab".repeat(20);
    private static final Event EVENT = new Event("FixtureEvent", List.of());
    private static final String SIGNATURE = EventEncoder.encode(EVENT);
    private static final BigInteger CHAIN = BigInteger.valueOf(11155111);
    private static final long FIRST_BLOCK = 101;
    private static final long SECOND_BLOCK = 102;

    private final List<EventPollingFallbackService> services = new ArrayList<>();
    private final List<BlockRange> queriedRanges = new ArrayList<>();
    private final Map<Long, String> canonicalBlocks = new HashMap<>();
    private List<EthLog.LogObject> publishedLogs = List.of();
    private String unavailableBlock;
    private boolean logsUnavailable;
    private long head;
    private Web3j web3j;
    private EmbeddedDatabase database;
    private JdbcTemplate jdbc;

    @BeforeEach
    void setUp() throws IOException {
        database = new EmbeddedDatabaseBuilder().setType(EmbeddedDatabaseType.H2)
            .setName("event-journal-" + UUID.randomUUID() + ";MODE=MySQL").build();
        new ResourceDatabasePopulator(new ClassPathResource("db/migration/V40__durable_contract_event_journal.sql"))
            .execute(database);
        jdbc = new JdbcTemplate(database);
        // Apply V45 to the empty V40 schema with one ALTER operation per statement for H2.
        jdbc.execute("ALTER TABLE contract_event_journal ADD chain_id DECIMAL(65, 0) NOT NULL");
        jdbc.execute("ALTER TABLE contract_event_journal ADD block_hash VARCHAR(128) NOT NULL");
        jdbc.execute("ALTER TABLE contract_event_journal ADD confirmations DECIMAL(65, 0) NOT NULL DEFAULT 0");
        jdbc.execute("ALTER TABLE contract_event_journal ADD canonical_status VARCHAR(16) NOT NULL DEFAULT 'UNKNOWN'");
        jdbc.execute("ALTER TABLE contract_event_journal DROP PRIMARY KEY");
        jdbc.execute("ALTER TABLE contract_event_journal ADD PRIMARY KEY "
            + "(chain_id, contract_address, event_signature, transaction_hash, block_hash, block_number, log_index)");
        jdbc.execute("ALTER TABLE contract_event_cursor ADD chain_id DECIMAL(65, 0) NOT NULL");
        jdbc.execute("ALTER TABLE contract_event_cursor ADD last_processed_block_hash VARCHAR(128)");
        jdbc.execute("ALTER TABLE contract_event_cursor DROP PRIMARY KEY");
        jdbc.execute("ALTER TABLE contract_event_cursor ADD PRIMARY KEY (chain_id, contract_address, event_signature)");

        Web3jService rpc = mock(Web3jService.class);
        web3j = Web3j.build(rpc);
        EthChainId chainId = new EthChainId();
        chainId.setResult(Numeric.encodeQuantity(CHAIN));
        when(rpc.send(any(Request.class), eq(EthChainId.class))).thenReturn(chainId);
        when(rpc.send(any(Request.class), eq(EthBlockNumber.class))).thenAnswer(call -> {
            EthBlockNumber response = new EthBlockNumber();
            response.setResult(quantity(head));
            return response;
        });
        when(rpc.send(any(Request.class), eq(EthBlock.class))).thenAnswer(call -> {
            Request<?, ?> request = call.getArgument(0);
            String selector = (String) request.getParams().getFirst();
            if (request.getMethod().equals("eth_getBlockByHash")) {
                return canonicalBlocks.entrySet().stream()
                    .filter(entry -> entry.getValue().equals(selector))
                    .findFirst().map(entry -> block(entry.getKey(), selector)).orElseGet(EthBlock::new);
            }
            long number = Numeric.decodeQuantity(selector).longValueExact();
            if (Long.toString(number).equals(unavailableBlock)) throw new IOException("RPC timeout for block number");
            return block(number, canonicalBlocks.get(number));
        });
        when(rpc.send(any(Request.class), eq(EthLog.class))).thenAnswer(call -> {
            Request<?, ?> request = call.getArgument(0);
            EthFilter filter = (EthFilter) request.getParams().getFirst();
            assertThat(filter.getAddress()).containsExactly(CONTRACT);
            assertThat(filter.getTopics().getFirst().getValue()).isEqualTo(SIGNATURE);
            long from = Numeric.decodeQuantity(filter.getFromBlock().getValue()).longValueExact();
            long through = Numeric.decodeQuantity(filter.getToBlock().getValue()).longValueExact();
            queriedRanges.add(new BlockRange(from, through));
            if (logsUnavailable) throw new IOException("RPC timeout for logs");
            EthLog response = new EthLog();
            var matchingLogs = publishedLogs.stream().filter(log -> {
                long number = log.getBlockNumber().longValueExact();
                return number >= from && number <= through;
            }).toList();
            response.setResult(new ArrayList<>(matchingLogs));
            return response;
        });
    }

    @AfterEach
    void closeResources() {
        for (var service : services) {
            service.stop();
            var scheduler = (ScheduledExecutorService) ReflectionTestUtils.getField(service, "scheduler");
            scheduler.shutdownNow();
        }
        if (web3j != null) web3j.shutdown();
        if (database != null) database.shutdown();
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void retriesWithoutReapplyingCompletedEventsAndAdvancesWhenTheRangeIsResolved(boolean recovers) {
        String firstHash = hash(1);
        String secondHash = hash(2);
        canonicalBlocks.put(FIRST_BLOCK, firstHash);
        canonicalBlocks.put(SECOND_BLOCK, secondHash);
        publishedLogs = List.of(log(FIRST_BLOCK, firstHash, 11), log(SECOND_BLOCK, secondHash, 12));
        head = SECOND_BLOCK + 2;
        var handled = new ArrayList<String>();
        var initial = start(log -> {
            handled.add(log.getBlockHash());
            if (secondHash.equals(log.getBlockHash())) throw new IllegalStateException("Dependency unavailable");
        });

        poll(initial);

        assertThat(event(firstHash)).containsEntry("status", "DONE").containsEntry("attempts", 1);
        assertThat(event(secondHash)).containsEntry("status", "FAILED").containsEntry("attempts", 1)
            .containsEntry("canonical_status", "UNKNOWN").containsEntry("lease_id", null);
        assertThat(cursor()).isEmpty();
        initial.stop();
        var restarted = start(log -> {
            handled.add(log.getBlockHash());
            if (!recovers) throw new IllegalStateException("Dependency still unavailable");
        });
        poll(restarted);
        assertThat(handled).containsExactly(firstHash, secondHash);
        assertThat(cursor()).isEmpty();

        jdbc.update("UPDATE contract_event_journal SET next_attempt_at = ? WHERE status = 'FAILED'",
            Timestamp.from(Instant.now().minusSeconds(60)));
        poll(restarted);

        assertThat(handled).containsExactly(firstHash, secondHash, secondHash);
        assertThat(event(secondHash)).containsEntry("status", recovers ? "DONE" : "DEAD_LETTER")
            .containsEntry("attempts", 2).containsEntry("lease_id", null);
        assertThat(queriedRanges).hasSize(3).containsOnly(new BlockRange(FIRST_BLOCK, SECOND_BLOCK));
        assertThat(cursor()).containsExactly(BigDecimal.valueOf(SECOND_BLOCK));
        var finalWorker = start(log -> { throw new AssertionError("A resolved range must not be redelivered"); });
        poll(finalWorker);
        assertThat(queriedRanges).hasSize(3);
    }

    @Test
    void canonicalityTimeoutPreservesTheJournalAndAReplacementBlockReplaysTheEvent() {
        String original = hash(1);
        String replacement = hash(2);
        head = FIRST_BLOCK + 2;
        canonicalBlocks.put(FIRST_BLOCK, original);
        publishedLogs = List.of(log(FIRST_BLOCK, original, 11));
        var handled = new ArrayList<String>();
        var service = start(log -> handled.add(log.getBlockHash()));
        poll(service);
        assertThat(event(original)).containsEntry("status", "DONE");
        assertThat(cursor()).containsExactly(BigDecimal.valueOf(FIRST_BLOCK));

        unavailableBlock = Long.toString(FIRST_BLOCK);
        canonicalBlocks.put(FIRST_BLOCK, replacement);
        publishedLogs = List.of(log(FIRST_BLOCK, replacement, 11));
        poll(service);
        assertThat(queriedRanges).containsExactly(new BlockRange(FIRST_BLOCK, FIRST_BLOCK));
        assertThat(event(original)).containsEntry("canonical_status", "CANONICAL");
        assertThat(handled).containsExactly(original);

        unavailableBlock = null;
        poll(service);
        assertThat(handled).containsExactly(original, replacement);
        assertThat(queriedRanges).containsExactly(
            new BlockRange(FIRST_BLOCK, FIRST_BLOCK), new BlockRange(FIRST_BLOCK, FIRST_BLOCK));
        assertThat(event(original)).containsEntry("status", "ORPHANED").containsEntry("canonical_status", "ORPHANED");
        assertThat(event(replacement)).containsEntry("status", "DONE").containsEntry("canonical_status", "CANONICAL")
            .containsEntry("confirmations", BigDecimal.valueOf(2));
        assertThat(cursor()).containsExactly(BigDecimal.valueOf(FIRST_BLOCK));
        assertThat(jdbc.queryForObject("SELECT last_processed_block_hash FROM contract_event_cursor", String.class))
            .isEqualTo(replacement);
    }

    @Test
    void cursorProvesReplayOnlyAfterSuccessfullyScanningTheReplacementBlock() {
        String original = hash(1);
        String replacement = hash(2);
        head = FIRST_BLOCK + 2;
        canonicalBlocks.put(FIRST_BLOCK, original);
        publishedLogs = List.of(log(FIRST_BLOCK, original, 11));
        var service = start(log -> { });
        poll(service);

        canonicalBlocks.put(FIRST_BLOCK, replacement);
        publishedLogs = List.of();
        logsUnavailable = true;
        poll(service);
        assertThat(event(original)).containsEntry("canonical_status", "ORPHANED");
        assertThat(cursor()).containsExactly(BigDecimal.valueOf(FIRST_BLOCK - 1));
        assertThat(jdbc.queryForObject("SELECT last_processed_block_hash FROM contract_event_cursor", String.class))
            .isNull();

        logsUnavailable = false;
        poll(service);
        assertThat(cursor()).containsExactly(BigDecimal.valueOf(FIRST_BLOCK));
        assertThat(jdbc.queryForObject("SELECT last_processed_block_hash FROM contract_event_cursor", String.class))
            .isEqualTo(replacement);
        assertThat(event(original)).containsEntry("canonical_status", "ORPHANED");
    }

    private EventPollingFallbackService start(Consumer<Log> handler) {
        var service = new EventPollingFallbackService(jdbc, new DataSourceTransactionManager(database));
        ReflectionTestUtils.setField(service, "requiredConfirmations", 2);
        ReflectionTestUtils.setField(service, "lookbackBlocks", 10);
        ReflectionTestUtils.setField(service, "maxBlockRange", 10);
        ReflectionTestUtils.setField(service, "maxProcessingAttempts", 2);
        ReflectionTestUtils.setField(service, "retryDelaySeconds", 60);
        service.initialize(web3j, CONTRACT);
        service.start();
        service.registerEvent("FixtureEvent", EVENT, BigInteger.valueOf(FIRST_BLOCK - 1), handler);
        services.add(service);
        return service;
    }

    private void poll(EventPollingFallbackService service) {
        // Invoke the existing timer entry point without wall-clock sleeps in the test.
        ReflectionTestUtils.invokeMethod(service, "pollForMissedEvents");
    }

    private Map<String, Object> event(String blockHash) {
        return jdbc.queryForMap("SELECT * FROM contract_event_journal WHERE chain_id = ? AND block_hash = ?", CHAIN, blockHash);
    }

    private List<BigDecimal> cursor() {
        return jdbc.queryForList("SELECT last_processed_block FROM contract_event_cursor WHERE chain_id = ?",
            BigDecimal.class, CHAIN);
    }

    private static EthBlock block(long number, String hash) {
        EthBlock response = new EthBlock();
        if (hash != null) {
            EthBlock.Block block = new EthBlock.Block();
            block.setNumber(quantity(number));
            block.setHash(hash);
            response.setResult(block);
        }
        return response;
    }

    private static EthLog.LogObject log(long number, String blockHash, long transaction) {
        var log = new EthLog.LogObject();
        log.setAddress(CONTRACT);
        log.setBlockNumber(quantity(number));
        log.setBlockHash(blockHash);
        log.setTransactionHash(hash(transaction));
        log.setLogIndex("0x0");
        log.setTopics(List.of(SIGNATURE));
        return log;
    }

    private static String quantity(long value) {
        return Numeric.encodeQuantity(BigInteger.valueOf(value));
    }

    private static String hash(long value) {
        return Numeric.toHexStringWithPrefixZeroPadded(BigInteger.valueOf(value), 64);
    }

    private record BlockRange(long from, long through) { }
}
