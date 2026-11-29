package decentralabs.blockchain.config;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.HexFormat;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ByteArrayResource;
import org.web3j.protocol.Web3j;
import org.web3j.protocol.core.DefaultBlockParameterName;
import org.web3j.protocol.core.Request;
import org.web3j.protocol.core.methods.request.Transaction;
import org.web3j.protocol.core.methods.response.EthCall;
import org.web3j.protocol.core.methods.response.EthChainId;
import org.web3j.protocol.core.methods.response.EthGetCode;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.when;

class ContractDeploymentVerifierTest {

    private static final String DIAMOND = "0x1111111111111111111111111111111111111111";
    private static final String OWNER = "0x2222222222222222222222222222222222222222";
    private static final String FACET = "0x3333333333333333333333333333333333333333";
    private static final String CODE_HASH = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private static final String DIAMOND_CODE_HASH = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private static final String DEFAULT_ADMIN_ROLE =
        "0x0000000000000000000000000000000000000000000000000000000000000000";

    @Test
    void acceptsADeploymentThatMatchesTheConfiguredDiamondAndLoupeSnapshot() {
        ContractDeploymentVerifier.DeploymentManifest manifest = manifest();
        ContractDeploymentVerifier.SelectorManifest selectorManifest = selectorManifest();
        ContractDeploymentVerifier.ContractSnapshot snapshot = snapshot();

        assertThatCode(() -> ContractDeploymentVerifier.validateSnapshot(
            DIAMOND, "sepolia", "credit-ledger-v1", "abi-sha", "selector-sha",
            manifest, selectorManifest, snapshot
        )).doesNotThrowAnyException();
    }

    @Test
    void rejectsAManifestExplicitlyMarkedAsPendingUpgrade() {
        ContractDeploymentVerifier.DeploymentManifest active = manifest();
        ContractDeploymentVerifier.DeploymentManifest pending = new ContractDeploymentVerifier.DeploymentManifest(
            active.schemaVersion(), "pending-upgrade", active.network(), active.chainId(), active.abiVersion(),
            active.abiSha256(), active.selectorManifestSha256(), active.diamondAddress(), active.expectedOwner(),
            active.expectedDefaultAdminRole(), active.criticalAddresses(), active.criticalCodeHashes(), active.facets()
        );

        assertThatThrownBy(() -> ContractDeploymentVerifier.validateSnapshot(
            DIAMOND, "sepolia", "credit-ledger-v1", "abi-sha", "selector-sha",
            pending, selectorManifest(), snapshot()
        )).isInstanceOf(IllegalStateException.class).hasMessageContaining("pending-upgrade");
    }

    @Test
    void rejectsAConfiguredDiamondDifferentFromTheDeploymentManifest() {
        assertThatThrownBy(() -> ContractDeploymentVerifier.validateSnapshot(
            "0x4444444444444444444444444444444444444444", "sepolia", "credit-ledger-v1",
            "abi-sha", "selector-sha", manifest(), selectorManifest(), snapshot()
        )).isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("configured address");
    }

    @Test
    void rejectsWrongChainOwnerCodeOrMissingLoupeEvidence() {
        ContractDeploymentVerifier.ContractSnapshot wrongChain = new ContractDeploymentVerifier.ContractSnapshot(
            BigInteger.ONE, snapshot().codeHashes(), OWNER, DEFAULT_ADMIN_ROLE, true, true,
            snapshot().facetAddresses(), snapshot().facetSelectors()
        );

        assertThatThrownBy(() -> ContractDeploymentVerifier.validateSnapshot(
            DIAMOND, "sepolia", "credit-ledger-v1", "abi-sha", "selector-sha",
            manifest(), selectorManifest(), wrongChain
        )).isInstanceOf(IllegalStateException.class).hasMessageContaining("chain ID");

        ContractDeploymentVerifier.ContractSnapshot wrongOwner = new ContractDeploymentVerifier.ContractSnapshot(
            snapshot().chainId(), snapshot().codeHashes(), FACET, DEFAULT_ADMIN_ROLE, true, true,
            snapshot().facetAddresses(), snapshot().facetSelectors()
        );
        assertThatThrownBy(() -> ContractDeploymentVerifier.validateSnapshot(
            DIAMOND, "sepolia", "credit-ledger-v1", "abi-sha", "selector-sha",
            manifest(), selectorManifest(), wrongOwner
        )).isInstanceOf(IllegalStateException.class).hasMessageContaining("owner");

        ContractDeploymentVerifier.ContractSnapshot noLoupe = new ContractDeploymentVerifier.ContractSnapshot(
            snapshot().chainId(), Map.of(DIAMOND, "0xwrong"), OWNER, DEFAULT_ADMIN_ROLE, true, false,
            snapshot().facetAddresses(), snapshot().facetSelectors()
        );
        assertThatThrownBy(() -> ContractDeploymentVerifier.validateSnapshot(
            DIAMOND, "sepolia", "credit-ledger-v1", "abi-sha", "selector-sha",
            manifest(), selectorManifest(), noLoupe
        )).isInstanceOf(IllegalStateException.class).hasMessageContaining("loupe");
    }

    @Test
    void rejectsSelectorManifestMismatch() {
        ContractDeploymentVerifier.ContractSnapshot missingSelector = new ContractDeploymentVerifier.ContractSnapshot(
            snapshot().chainId(), snapshot().codeHashes(), OWNER, DEFAULT_ADMIN_ROLE, true, true,
            snapshot().facetAddresses(), Map.of(FACET, Set.of())
        );

        assertThatThrownBy(() -> ContractDeploymentVerifier.validateSnapshot(
            DIAMOND, "sepolia", "credit-ledger-v1", "abi-sha", "selector-sha",
            manifest(), selectorManifest(), missingSelector
        )).isInstanceOf(IllegalStateException.class).hasMessageContaining("selector");
    }

    @Test
    void productionConfigurationDoesNotProvideAContractAddressFallback() throws IOException {
        Properties properties = new Properties();
        try (var input = Files.newInputStream(Path.of("src/main/resources/application.properties"))) {
            properties.load(input);
        }

        assertThat(properties.getProperty("contract.address")).isEqualTo("${CONTRACT_ADDRESS}");
    }

    @Test
    void sessionStartedAttestationDomainUsesTheCanonicalContractConfiguration() throws IOException {
        Properties properties = new Properties();
        try (var input = Files.newInputStream(Path.of("src/main/resources/application.properties"))) {
            properties.load(input);
        }

        assertThat(properties.getProperty("session.attestation.domain.name"))
            .isEqualTo("DecentraLabsSession");
        assertThat(properties.getProperty("session.attestation.domain.version"))
            .isEqualTo("1");
        assertThat(properties.getProperty("session.attestation.domain.chain-id"))
            .isEqualTo("${INTENT_DOMAIN_CHAIN_ID:11155111}");
        assertThat(properties.getProperty("session.attestation.domain.verifying-contract"))
            .isEqualTo("${contract.address}");
    }

    @Test
    void selectorManifestDeserializesFacetTargets() throws IOException {
        ObjectMapper objectMapper = new ObjectMapper();
        try (InputStream input = getClass().getResourceAsStream("/contract/selector-manifest.json")) {
            assertThat(input).isNotNull();
            ContractDeploymentVerifier.SelectorManifest manifest = objectMapper.readValue(
                input, ContractDeploymentVerifier.SelectorManifest.class
            );

            assertThat(manifest.facets()).isNotEmpty();
            assertThat(manifest.facets()).allSatisfy(facet -> assertThat(facet.target()).isNotBlank());
            assertThat(manifest.internalRoutingFunctions()).isNotEmpty();
            assertThat(manifest.forbiddenFunctions()).isNotEmpty();
        }
    }

    @Test
    void packagesTheCanonicalDiamondAbiForStartupVerification() throws Exception {
        ObjectMapper objectMapper = new ObjectMapper();
        ContractDeploymentVerifier.DeploymentManifest deploymentManifest;
        try (InputStream input = getClass().getResourceAsStream("/contract/deployment-manifest.json")) {
            assertThat(input).isNotNull();
            deploymentManifest = objectMapper.readValue(
                input, ContractDeploymentVerifier.DeploymentManifest.class
            );
        }

        try (InputStream input = getClass().getResourceAsStream("/abi/Diamond.json")) {
            assertThat(input).isNotNull();
            String actualHash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(
                input.readAllBytes()
            ));
            assertThat(actualHash).isEqualTo(deploymentManifest.abiSha256());
        }
    }

    @Test
    @DisplayName("Startup verifier checks bytecode and reads the complete empty-facet Diamond snapshot")
    void runVerifiesRpcSnapshotWhenDiamondHasNoFacets() throws Exception {
        byte[] abi = "minimal test ABI".getBytes(StandardCharsets.UTF_8);
        String code = "0x6000600055";
        String defaultRole = "0x" + "12".repeat(32);
        ObjectMapper mapper = new ObjectMapper();
        ContractDeploymentVerifier.SelectorManifest selectorManifest = new ContractDeploymentVerifier.SelectorManifest(
            1, "credit-ledger", List.of(), List.of(), List.of(), List.of()
        );
        byte[] selectorBytes = mapper.writeValueAsBytes(selectorManifest);
        ContractDeploymentVerifier.DeploymentManifest deployment = new ContractDeploymentVerifier.DeploymentManifest(
            1, "active", "testnet", BigInteger.valueOf(31337), "credit-ledger-v1", sha256(abi), sha256(selectorBytes),
            DIAMOND, OWNER, defaultRole, Map.of(), Map.of(), List.of()
        );
        ByteArrayResource deploymentResource = jsonResource(mapper.writeValueAsBytes(deployment));
        ByteArrayResource selectorResource = jsonResource(selectorBytes);
        ByteArrayResource abiResource = new ByteArrayResource(abi);

        Web3j web3j = mock(Web3j.class);
        EthChainId chainId = new EthChainId();
        chainId.setResult("0x7a69");
        doReturn(request(chainId)).when(web3j).ethChainId();
        EthGetCode codeResult = new EthGetCode();
        codeResult.setResult(code);
        doReturn(request(codeResult)).when(web3j).ethGetCode(eq(DIAMOND), eq(DefaultBlockParameterName.LATEST));
        when(web3j.ethCall(any(Transaction.class), eq(DefaultBlockParameterName.LATEST)))
            .thenAnswer(invocation -> {
                Transaction tx = invocation.getArgument(0);
                String callData = tx.getData().toLowerCase();
                String value;
                if (callData.startsWith(ContractDeploymentVerifier.selectorFor("owner()"))) {
                    value = encodeAddress(OWNER);
                } else if (callData.startsWith(ContractDeploymentVerifier.selectorFor("DEFAULT_ADMIN_ROLE()"))) {
                    value = defaultRole;
                } else if (callData.startsWith(ContractDeploymentVerifier.selectorFor("hasRole(bytes32,address)"))) {
                    value = encodeBool(true);
                } else if (callData.startsWith(ContractDeploymentVerifier.selectorFor("supportsInterface(bytes4)"))) {
                    value = encodeBool(true);
                } else if (callData.startsWith(ContractDeploymentVerifier.selectorFor("facetAddresses()"))) {
                    value = "0x" + word(BigInteger.valueOf(32)) + word(BigInteger.ZERO);
                } else {
                    throw new AssertionError("Unexpected loupe request: " + callData);
                }
                EthCall result = new EthCall();
                result.setResult(value);
                return request(result);
            });

        ContractDeploymentVerifier verifier = new ContractDeploymentVerifier(
            web3j, mapper, DIAMOND, "testnet", "credit-ledger-v1",
            deploymentResource, selectorResource, abiResource
        );

        assertThatCode(() -> verifier.run(null)).doesNotThrowAnyException();
    }

    @Test
    @DisplayName("Startup verifier fails closed when the configured Diamond address has no bytecode")
    void runRejectsEmptyDiamondBytecodeBeforeMakingContractCalls() throws Exception {
        Web3j web3j = mock(Web3j.class);
        ObjectMapper mapper = new ObjectMapper();
        EthChainId chainId = new EthChainId();
        chainId.setResult("0x7a69");
        doReturn(request(chainId)).when(web3j).ethChainId();
        EthGetCode emptyCode = new EthGetCode();
        emptyCode.setResult("0x");
        doReturn(request(emptyCode)).when(web3j).ethGetCode(eq(DIAMOND), eq(DefaultBlockParameterName.LATEST));

        ContractDeploymentVerifier verifier = new ContractDeploymentVerifier(
            web3j,
            mapper,
            DIAMOND,
            "sepolia",
            "credit-ledger-v1",
            jsonResource(mapper.writeValueAsBytes(manifest())),
            jsonResource(mapper.writeValueAsBytes(selectorManifest())),
            new ByteArrayResource("abi".getBytes(StandardCharsets.UTF_8))
        );

        assertThatThrownBy(() -> verifier.run(null))
            .isInstanceOf(IllegalStateException.class).hasMessageContaining("no bytecode");
    }

    private static String sha256(byte[] value) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value));
    }

    private static ByteArrayResource jsonResource(byte[] bytes) {
        return new ByteArrayResource(bytes) {
            @Override
            public String getFilename() {
                return "test.json";
            }
        };
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    private static Request<?, EthChainId> request(EthChainId value) throws IOException {
        Request request = mock(Request.class);
        doReturn(value).when(request).send();
        return request;
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    private static Request<?, EthGetCode> request(EthGetCode value) throws IOException {
        Request request = mock(Request.class);
        doReturn(value).when(request).send();
        return request;
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    private static Request<?, EthCall> request(EthCall value) throws IOException {
        Request request = mock(Request.class);
        doReturn(value).when(request).send();
        return request;
    }

    private static String encodeAddress(String address) {
        return "0x" + "0".repeat(24) + address.substring(2).toLowerCase();
    }

    private static String encodeBool(boolean value) {
        return "0x" + word(value ? BigInteger.ONE : BigInteger.ZERO);
    }

    private static String word(BigInteger value) {
        String hex = value.toString(16);
        return "0".repeat(64 - hex.length()) + hex;
    }

    private static ContractDeploymentVerifier.DeploymentManifest manifest() {
        return new ContractDeploymentVerifier.DeploymentManifest(
            1, "active", "sepolia", BigInteger.valueOf(11155111), "credit-ledger-v1", "abi-sha", "selector-sha",
            DIAMOND, OWNER, DEFAULT_ADMIN_ROLE,
            Map.of("DiamondInit", FACET), Map.of(DIAMOND, DIAMOND_CODE_HASH),
            List.of(new ContractDeploymentVerifier.FacetExpectation("CoreFacet", FACET, CODE_HASH))
        );
    }

    private static ContractDeploymentVerifier.SelectorManifest selectorManifest() {
        return new ContractDeploymentVerifier.SelectorManifest(
            1, "credit-ledger",
            List.of(new ContractDeploymentVerifier.SelectorFacet(
                "CoreFacet", "contracts/facets/CoreFacet.sol:CoreFacet", List.of("foo()")
            )),
            List.of("foo()"),
            List.of("legacy()"),
            List.of("bar()")
        );
    }

    private static ContractDeploymentVerifier.ContractSnapshot snapshot() {
        String selector = ContractDeploymentVerifier.selectorFor("foo()");
        return new ContractDeploymentVerifier.ContractSnapshot(
            BigInteger.valueOf(11155111),
            Map.of(DIAMOND, DIAMOND_CODE_HASH, FACET, CODE_HASH),
            OWNER, DEFAULT_ADMIN_ROLE, true, true,
            Set.of(FACET), Map.of(FACET, Set.of(selector))
        );
    }
}
