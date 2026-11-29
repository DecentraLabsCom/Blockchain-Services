package decentralabs.blockchain.service.labadmin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;

import com.fasterxml.jackson.databind.ObjectMapper;
import decentralabs.blockchain.contract.Diamond;
import decentralabs.blockchain.dto.health.LabMetadata;
import decentralabs.blockchain.dto.labadmin.LabAdminReservation;
import decentralabs.blockchain.dto.labadmin.LabAdminCancellationOption;
import decentralabs.blockchain.dto.labadmin.LabAdminPublishRequest;
import decentralabs.blockchain.security.LabAdminGatewayScope;
import decentralabs.blockchain.service.BackendUrlResolver;
import decentralabs.blockchain.service.guacamole.GuacamoleProvisioningService;
import decentralabs.blockchain.service.health.LabMetadataService;
import decentralabs.blockchain.service.provider.StationCapacityService;
import decentralabs.blockchain.service.wallet.InstitutionalTxManagerProvider;
import decentralabs.blockchain.service.wallet.InstitutionalWalletService;
import decentralabs.blockchain.service.wallet.WalletService;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Arrays;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.mockito.MockedStatic;
import org.web3j.protocol.Web3j;
import org.web3j.protocol.core.Request;
import org.web3j.protocol.core.methods.response.EthGasPrice;
import org.web3j.protocol.core.methods.response.Log;
import org.web3j.protocol.core.methods.response.TransactionReceipt;
import org.web3j.protocol.core.RemoteFunctionCall;
import org.web3j.tx.TransactionManager;
import org.web3j.tx.gas.ContractGasProvider;
import org.web3j.utils.Numeric;

class LabAdminServiceTest {

    @TempDir
    Path tempDir;

    private LabAdminService service;
    private WalletService walletService;
    private InstitutionalWalletService institutionalWalletService;
    private LabMetadataService labMetadataService;
    private LabContentRetentionService contentRetentionService;
    private StationCapacityService stationCapacityService;

    @BeforeEach
    void setUp() {
        BackendUrlResolver resolver = mock(BackendUrlResolver.class);
        when(resolver.resolveBaseDomain()).thenReturn("https://lab.example.edu");

        walletService = mock(WalletService.class);
        institutionalWalletService = mock(InstitutionalWalletService.class);
        labMetadataService = mock(LabMetadataService.class);
        stationCapacityService = new StationCapacityService(new ObjectMapper(), "", "", 100, false);
        contentRetentionService = spy(new LabContentRetentionService());
        ReflectionTestUtils.setField(contentRetentionService, "contentBasePath", tempDir.resolve("lab-content").toString());
        service = new LabAdminService(
            institutionalWalletService,
            mock(InstitutionalTxManagerProvider.class),
            walletService,
            resolver,
            new ObjectMapper(),
            mock(GuacamoleProvisioningService.class),
            contentRetentionService,
            labMetadataService,
            stationCapacityService
        );
        ReflectionTestUtils.setField(service, "contentBasePath", tempDir.resolve("lab-content").toString());
        ReflectionTestUtils.setField(service, "fmuDataPath", tempDir.resolve("fmu-data").toString());
        service = spy(service);
    }

    @Test
    void listLabsIncludesMetadataNameAndLeavesMissingNamesForUiFallback() throws Exception {
        String wallet = "0x1111111111111111111111111111111111111111";
        BigInteger namedLabId = BigInteger.ONE;
        BigInteger unnamedLabId = BigInteger.TWO;
        Diamond diamond = mock(Diamond.class);
        RemoteFunctionCall<Diamond.Lab> namedLabCall = mockRemoteFunctionCall();
        RemoteFunctionCall<Diamond.Lab> unnamedLabCall = mockRemoteFunctionCall();
        RemoteFunctionCall<Boolean> namedListedCall = mockRemoteFunctionCall();
        RemoteFunctionCall<Boolean> unnamedListedCall = mockRemoteFunctionCall();
        Diamond.Lab namedLab = new Diamond.Lab(
            namedLabId,
            new Diamond.LabBase(
                "https://lab.example.edu/lab-content/content/state-space/metadata.json",
                BigInteger.ONE,
                "https://lab.example.edu/fmu",
                "StateSpace.fmu",
                BigInteger.ZERO,
                BigInteger.ONE
            )
        );
        Diamond.Lab unnamedLab = new Diamond.Lab(
            unnamedLabId,
            new Diamond.LabBase(
                "https://lab.example.edu/lab-content/content/remote/metadata.json",
                BigInteger.ONE,
                "https://lab.example.edu/guacamole",
                "guac:id:2",
                BigInteger.ZERO,
                BigInteger.ZERO
            )
        );

        when(institutionalWalletService.isConfigured()).thenReturn(true);
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(wallet);
        when(walletService.isLabProvider(wallet)).thenReturn(true);
        when(walletService.getLabsOwnedByProvider(wallet)).thenReturn(List.of(namedLabId, unnamedLabId));
        when(diamond.getLab(namedLabId)).thenReturn(namedLabCall);
        when(diamond.getLab(unnamedLabId)).thenReturn(unnamedLabCall);
        when(namedLabCall.send()).thenReturn(namedLab);
        when(unnamedLabCall.send()).thenReturn(unnamedLab);
        when(diamond.isLabListed(namedLabId)).thenReturn(namedListedCall);
        when(diamond.isLabListed(unnamedLabId)).thenReturn(unnamedListedCall);
        when(namedListedCall.send()).thenReturn(true);
        when(unnamedListedCall.send()).thenReturn(true);
        when(labMetadataService.getLabMetadataForLab(namedLabId)).thenReturn(LabMetadata.builder()
            .name("StateSpace")
            .description("State-space simulation laboratory")
            .documentation(List.of("https://docs.example.com/manual.pdf", "https://docs.example.com/guide.html"))
            .termsOfUse(Map.of("url", "https://docs.example.com/terms.html"))
            .build());
        when(labMetadataService.getLabDisplayNameForLab(unnamedLabId))
            .thenThrow(new IllegalStateException("Metadata unavailable"));
        doReturn(diamond).when(service).loadReadonlyDiamond();

        Map<String, Object> response = service.listLabs();
        List<?> labs = (List<?>) response.get("labs");

        assertThat(labs).hasSize(2);
        assertThat(((Map<?, ?>) labs.get(0)).get("name")).isEqualTo("StateSpace");
        assertThat(((Map<?, ?>) labs.get(0)).get("description")).isEqualTo("State-space simulation laboratory");
        assertThat(((Map<?, ?>) labs.get(0)).get("documentation")).isEqualTo(
            List.of("https://docs.example.com/manual.pdf", "https://docs.example.com/guide.html")
        );
        assertThat(((Map<?, ?>) labs.get(0)).get("termsOfUse")).isEqualTo(
            Map.of("url", "https://docs.example.com/terms.html")
        );
        assertThat(((Map<?, ?>) labs.get(1)).containsKey("name")).isFalse();
    }

    @Test
    void statusPublishesShallowFmuInventoryAndDoesNotProbeProviderWithoutAWallet() throws Exception {
        Path fmuRoot = tempDir.resolve("fmu-data");
        Files.createDirectories(fmuRoot.resolve("models"));
        Files.createDirectories(fmuRoot.resolve("models/deep"));
        Files.createDirectories(fmuRoot.resolve("models/deep/too-deep"));
        Files.write(fmuRoot.resolve("models/Tank.FMU"), new byte[] {1, 2, 3});
        Files.write(fmuRoot.resolve("models/readme.txt"), new byte[] {4});
        Files.write(fmuRoot.resolve("models/deep/Clock.fmu"), new byte[] {5, 6});
        Files.write(fmuRoot.resolve("models/deep/too-deep/Ignored.fmu"), new byte[] {7});
        ReflectionTestUtils.setField(service, "fmuDataPath", fmuRoot.toString());
        when(institutionalWalletService.isConfigured()).thenReturn(false);

        Map<String, Object> status = service.status();

        assertThat(status).containsEntry("success", true)
            .containsEntry("walletConfigured", false)
            .containsEntry("publicBaseUrl", "https://lab.example.edu")
            .containsEntry("contentBaseUrl", "https://lab.example.edu/lab-content")
            .containsEntry("recommendedRemoteAccessURI", "https://lab.example.edu/guacamole")
            .containsEntry("recommendedFmuAccessURI", "https://lab.example.edu/fmu");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> inventory = (List<Map<String, Object>>) status.get("fmuInventory");
        assertThat(inventory).extracting(item -> item.get("fileName"))
            .containsExactlyInAnyOrder("Tank.FMU", "Clock.fmu");
        assertThat(inventory).filteredOn(item -> "Tank.FMU".equals(item.get("fileName")))
            .singleElement()
            .satisfies(item -> assertThat(item)
                .containsEntry("relativePath", "models/Tank.FMU")
                .containsEntry("size", 3L));
        verify(walletService, never()).isLabProvider(any());
    }

    @Test
    void statusReportsProviderRoleOnlyAfterAnInstitutionalWalletIsConfigured() {
        String wallet = "0x1111111111111111111111111111111111111111";
        when(institutionalWalletService.isConfigured()).thenReturn(true);
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(wallet);
        when(walletService.isLabProvider(wallet)).thenReturn(true);

        Map<String, Object> status = service.status();

        assertThat(status).containsEntry("walletConfigured", true)
            .containsEntry("providerAddress", wallet)
            .containsEntry("isProvider", true);
        verify(walletService).isLabProvider(wallet);
    }

    @Test
    void writableContractUsesNetworkGasAndFallsBackAccordingToConfiguredStrategy() throws Exception {
        String contractAddress = "0x00000000000000000000000000000000000000aa";
        Web3j web3j = mock(Web3j.class);
        TransactionManager transactionManager = mock(TransactionManager.class);
        InstitutionalTxManagerProvider managerProvider = mock(InstitutionalTxManagerProvider.class);
        when(walletService.getWeb3jInstance()).thenReturn(web3j);
        when(managerProvider.get(eq(web3j), eq("gas-policy-check"))).thenReturn(transactionManager);
        ReflectionTestUtils.setField(service, "txManagerProvider", managerProvider);
        ReflectionTestUtils.setField(service, "contractAddress", contractAddress);
        ReflectionTestUtils.setField(service, "contractGasLimit", BigInteger.valueOf(420_000));
        ReflectionTestUtils.setField(service, "defaultGasPriceGwei", BigInteger.valueOf(3));

        @SuppressWarnings("unchecked")
        Request<?, EthGasPrice> request = (Request<?, EthGasPrice>) mock(Request.class);
        @SuppressWarnings("unchecked")
        Request<?, EthGasPrice> emptyRequest = (Request<?, EthGasPrice>) mock(Request.class);
        EthGasPrice networkPrice = mock(EthGasPrice.class);
        org.mockito.Mockito.doReturn(request, emptyRequest, request).when(web3j).ethGasPrice();
        org.mockito.Mockito.doReturn(networkPrice).when(request).send();
        org.mockito.Mockito.doReturn(null).when(emptyRequest).send();
        when(networkPrice.getGasPrice()).thenReturn(BigInteger.valueOf(8_000_000_000L));

        java.util.List<ContractGasProvider> observedGas = new java.util.ArrayList<>();
        try (MockedStatic<Diamond> loader = org.mockito.Mockito.mockStatic(Diamond.class)) {
            loader.when(() -> Diamond.load(eq(contractAddress), eq(web3j), any(TransactionManager.class),
                any(ContractGasProvider.class))).thenAnswer(invocation -> {
                    observedGas.add(invocation.getArgument(3));
                    return mock(Diamond.class);
                });

            ReflectionTestUtils.setField(service, "gasPriceStrategy", "network");
            service.loadWritableDiamond("gas-policy-check");
            service.loadWritableDiamond("gas-policy-check");
            ReflectionTestUtils.setField(service, "gasPriceStrategy", "fixed");
            service.loadWritableDiamond("gas-policy-check");
            ReflectionTestUtils.setField(service, "gasPriceStrategy", "unexpected");
            service.loadWritableDiamond("gas-policy-check");

            assertThat(observedGas).hasSize(4);
            assertThat(observedGas.get(0).getGasPrice()).isEqualTo(BigInteger.valueOf(8_000_000_000L));
            assertThat(observedGas.get(1).getGasPrice()).isEqualTo(BigInteger.valueOf(3_000_000_000L));
            assertThat(observedGas.get(2).getGasPrice()).isEqualTo(BigInteger.valueOf(3_000_000_000L));
            assertThat(observedGas.get(3).getGasPrice()).isEqualTo(BigInteger.valueOf(8_000_000_000L));
            assertThat(observedGas.get(0).getGasLimit()).isEqualTo(BigInteger.valueOf(420_000));
            verify(web3j, org.mockito.Mockito.times(3)).ethGasPrice();
        }
    }

    @Test
    void actionableReservationPagingRejectsMalformedAndForeignLabCursors() throws Exception {
        String wallet = "0x1111111111111111111111111111111111111111";
        BigInteger ownedLabId = BigInteger.valueOf(7);
        when(institutionalWalletService.isConfigured()).thenReturn(true);
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(wallet);
        when(walletService.isLabProvider(wallet)).thenReturn(true);
        when(walletService.getLabsOwnedByProvider(wallet)).thenReturn(List.of(ownedLabId));
        doReturn(mock(Diamond.class)).when(service).loadReadonlyDiamond();

        assertThatThrownBy(() -> service.listActionableReservations(null, 0, 10, "%%%"))
            .isInstanceOf(IllegalArgumentException.class).hasMessage("Invalid reservation cursor");

        String foreignLabCursor = java.util.Base64.getUrlEncoder().withoutPadding()
            .encodeToString("v1|99|0".getBytes(StandardCharsets.UTF_8));
        assertThatThrownBy(() -> service.listActionableReservations(null, 0, 10, foreignLabCursor))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessage("Reservation cursor does not reference an owned lab");
    }

    @Test
    void actionableReservationPagingRejectsNegativeOffsetsAndEmptyPages() throws Exception {
        String wallet = "0x1111111111111111111111111111111111111111";
        when(institutionalWalletService.isConfigured()).thenReturn(true);
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(wallet);
        when(walletService.isLabProvider(wallet)).thenReturn(true);
        when(walletService.getLabsOwnedByProvider(wallet)).thenReturn(List.of());
        doReturn(mock(Diamond.class)).when(service).loadReadonlyDiamond();

        assertThatThrownBy(() -> service.listActionableReservations(null, -1, 10, null))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessage("Reservation offset must be non-negative");
        assertThatThrownBy(() -> service.listActionableReservations(null, 0, 0, null))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessage("Reservation limit must be positive");
    }

    @Test
    void saveAssetStoresImageUnderContentIdAndReturnsPublicUrl() throws Exception {
        MockMultipartFile file = new MockMultipartFile(
            "file",
            "cover.png",
            "image/png",
            "png".getBytes(StandardCharsets.UTF_8)
        );

        var response = service.saveAsset("lab-demo", "images", file);

        assertThat(response.success()).isTrue();
        assertThat(response.contentId()).isEqualTo("lab-demo");
        assertThat(response.url()).startsWith("https://lab.example.edu/lab-content/content/lab-demo/images/");
        assertThat(Files.exists(tempDir.resolve("lab-content").resolve(response.path().substring(1)))).isTrue();
    }

    @Test
    void documentUploadSanitizesClientFilenameAndUsesPdfExtensionWhenMissing() throws Exception {
        MockMultipartFile file = new MockMultipartFile(
            "file", "../../proposal final", "application/pdf", "%PDF-1.7\nterms".getBytes(StandardCharsets.UTF_8)
        );

        var response = service.saveAsset("institution-policy", "doc", file);

        assertThat(response.contentType()).isEqualTo("application/pdf");
        assertThat(response.path()).matches("/content/institution-policy/docs/[0-9a-f-]{36}-proposal_final\\.pdf");
        Path stored = tempDir.resolve("lab-content").resolve(response.path().substring(1));
        assertThat(Files.readString(stored)).isEqualTo("%PDF-1.7\nterms");
        assertThat(response.url()).isEqualTo("https://lab.example.edu/lab-content" + response.path());
    }

    @Test
    void publicUrlDeletionRemovesOnlyTheUploadedAssetAndMissingDeleteIsReported() throws Exception {
        MockMultipartFile file = new MockMultipartFile(
            "file", "manual.pdf", "application/pdf", "%PDF".getBytes(StandardCharsets.UTF_8)
        );
        var uploaded = service.saveAsset("lab-demo", "document", file);

        var deleted = service.deleteAsset(uploaded.url());

        assertThat(deleted.success()).isTrue();
        assertThat(deleted.deleted()).isTrue();
        assertThat(deleted.path()).isEqualTo(uploaded.path());
        assertThat(service.deleteAsset("lab-content" + uploaded.path()).deleted()).isFalse();
    }

    @Test
    void contentDeliveryEnforcesTombstonesAndReturnsSafeFallbackTypes() throws Exception {
        MockMultipartFile file = new MockMultipartFile(
            "file", "manual.pdf", "application/pdf", "%PDF-1.7\nmanual".getBytes(StandardCharsets.UTF_8)
        );
        var uploaded = service.saveAsset("lab-demo", "docs", file);
        String relativePath = uploaded.path().substring(1);

        var resource = service.loadContentResource(relativePath);
        assertThat(resource.exists()).isTrue();
        assertThat(resource.getContentAsString(StandardCharsets.UTF_8)).isEqualTo("%PDF-1.7\nmanual");
        assertThat(service.contentTypeFor(relativePath)).isNotBlank();
        assertThat(service.contentTypeFor("../outside.txt")).isEqualTo("application/octet-stream");
        assertThat(service.contentTypeFor("content/lab-demo/docs/missing.unrecognized-test-type"))
            .isEqualTo("application/octet-stream");

        var tombstone = tempDir.resolve("lab-content/content/lab-demo/.tombstone.json");
        Files.writeString(tombstone, "{}", StandardCharsets.UTF_8);
        assertThatThrownBy(() -> service.loadContentResource(relativePath))
            .isInstanceOf(java.io.FileNotFoundException.class).hasMessage("Content not found");
        assertThatThrownBy(() -> service.loadContentResource("../outside.txt"))
            .isInstanceOf(IllegalArgumentException.class).hasMessage("Invalid content path");
        assertThatThrownBy(() -> service.loadContentResource("content/lab-demo/docs/missing.pdf"))
            .isInstanceOf(java.io.FileNotFoundException.class).hasMessage("Content not found");
    }

    @Test
    void saveAssetRejectsInvalidImageMimeType() {
        MockMultipartFile file = new MockMultipartFile(
            "file",
            "cover.svg",
            "image/svg+xml",
            "<svg/>".getBytes(StandardCharsets.UTF_8)
        );

        assertThatThrownBy(() -> service.saveAsset("lab-demo", "images", file))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Only JPEG, PNG, WebP or GIF");
    }

    @Test
    void saveAssetRejectsTraversalContentId() {
        MockMultipartFile file = new MockMultipartFile(
            "file",
            "manual.pdf",
            "application/pdf",
            "%PDF".getBytes(StandardCharsets.UTF_8)
        );

        assertThatThrownBy(() -> service.saveAsset("../outside", "docs", file))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Invalid contentId");
    }

    @Test
    void deleteAssetRemovesUploadedAsset() throws Exception {
        MockMultipartFile file = new MockMultipartFile(
            "file",
            "manual.pdf",
            "application/pdf",
            "%PDF".getBytes(StandardCharsets.UTF_8)
        );
        var response = service.saveAsset("lab-demo", "docs", file);
        Path storedPath = tempDir.resolve("lab-content").resolve(response.path().substring(1));

        assertThat(Files.exists(storedPath)).isTrue();

        assertThat(service.deleteAsset(response.path()).deleted()).isTrue();
        assertThat(Files.exists(storedPath)).isFalse();
    }

    @Test
    void deleteAssetRejectsMetadataPath() {
        assertThatThrownBy(() -> service.deleteAsset("/content/lab-demo/metadata.json"))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Only uploaded image and document assets can be deleted");
    }

    @Test
    void deleteAssetRejectsTraversalPath() {
        assertThatThrownBy(() -> service.deleteAsset("/content/lab-demo/images/../../metadata.json"))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Invalid asset path");
    }

    @Test
    void normalizeGeneratedMetadataKeepsErc721AttributeShape() {
        Map<String, Object> metadata = new java.util.LinkedHashMap<>();
        metadata.put("name", "Circuit Lab");
        metadata.put("description", "Remote electronics lab");
        metadata.put("image", "https://lab.example.edu/lab-content/content/lab-demo/images/cover.png");
        metadata.put("demoEnabled", true);
        metadata.put("attributes", List.of(
            Map.of("trait_type", "category", "value", List.of("Electrical Engineering")),
            Map.of("trait_type", "keywords", "value", List.of("circuits", "remote")),
            Map.of("trait_type", "additionalImages", "value", List.of("https://lab.example.edu/lab-content/content/lab-demo/images/side.png")),
            Map.of("trait_type", "docs", "value", List.of("https://lab.example.edu/lab-content/content/lab-demo/docs/manual.pdf"))
        ));

        service.normalizeGeneratedMetadata(metadata);

        assertThat(metadata).doesNotContainKeys("category", "keywords", "images", "docs");
        assertThat(metadata.get("image")).isEqualTo("https://lab.example.edu/lab-content/content/lab-demo/images/cover.png");
        assertThat(metadata.get("demoEnabled")).isEqualTo(true);
        assertThat(metadata.get("attributes")).isNotNull();
    }

    @Test
    void normalizeGeneratedMetadataAllowsEmptyImageAliases() {
        Map<String, Object> metadata = new java.util.LinkedHashMap<>();
        metadata.put("name", "Lab Without Images");
        metadata.put("description", "A lab that has no image configured");
        metadata.put("image", "");
        metadata.put("attributes", List.of(
            Map.of("trait_type", "additionalImages", "value", List.of()),
            Map.of("trait_type", "docs", "value", List.of())
        ));

        service.normalizeGeneratedMetadata(metadata);

        assertThat(metadata).doesNotContainKeys("images", "docs", "periodRules");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> attributes = (List<Map<String, Object>>) metadata.get("attributes");
        assertThat(attributes).anyMatch(attribute ->
            "additionalImages".equals(attribute.get("trait_type"))
                && List.of().equals(attribute.get("value"))
        );
        assertThat(attributes).anyMatch(attribute ->
            "docs".equals(attribute.get("trait_type"))
                && List.of().equals(attribute.get("value"))
        );
    }

    @Test
    void normalizeGeneratedMetadataAllowsEmptyRootImageAlias() {
        Map<String, Object> metadata = new java.util.LinkedHashMap<>();
        metadata.put("name", "Root Alias Without Images");
        metadata.put("description", "A lab with an empty root image alias");
        metadata.put("images", List.of());

        service.normalizeGeneratedMetadata(metadata);

        assertThat(metadata).doesNotContainKeys("images", "docs", "periodRules");
        assertThat(metadata.get("attributes")).isNotNull();
    }

    @Test
    void normalizeGeneratedMetadataConvertsRootMediaAliasesToCanonicalAttributes() {
        Map<String, Object> metadata = new java.util.LinkedHashMap<>();
        metadata.put("name", "Aliased Lab");
        metadata.put("description", "Metadata with root media aliases");
        metadata.put("periodRules", Map.of(
            "startGranularity", "day",
            "minimumNoticeHours", 6,
            "allowCustomDateRange", true,
            "minDurationDays", 1,
            "maxDurationDays", 7,
            "enforceDailyWindow", true
        ));
        metadata.put("images", List.of(
            "https://lab.example.edu/lab-content/content/lab-demo/images/cover.png",
            "https://lab.example.edu/lab-content/content/lab-demo/images/side.png"
        ));
        metadata.put("docs", List.of("https://lab.example.edu/lab-content/content/lab-demo/docs/root.pdf"));
        metadata.put("attributes", List.of(
            Map.of("trait_type", "additionalImages", "value", List.of(
                "https://lab.example.edu/lab-content/content/lab-demo/images/detail.png"
            )),
            Map.of("trait_type", "docs", "value", List.of(
                "https://lab.example.edu/lab-content/content/lab-demo/docs/attribute.pdf"
            ))
        ));

        service.normalizeGeneratedMetadata(metadata);

        assertThat(metadata).doesNotContainKeys("images", "docs", "periodRules");
        assertThat(metadata.get("image"))
            .isEqualTo("https://lab.example.edu/lab-content/content/lab-demo/images/cover.png");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> attributes = (List<Map<String, Object>>) metadata.get("attributes");
        assertThat(attributes).anyMatch(attribute ->
            "additionalImages".equals(attribute.get("trait_type"))
                && List.of(
                    "https://lab.example.edu/lab-content/content/lab-demo/images/side.png",
                    "https://lab.example.edu/lab-content/content/lab-demo/images/detail.png"
                ).equals(attribute.get("value"))
        );
        assertThat(attributes).anyMatch(attribute ->
            "docs".equals(attribute.get("trait_type"))
                && List.of(
                    "https://lab.example.edu/lab-content/content/lab-demo/docs/root.pdf",
                    "https://lab.example.edu/lab-content/content/lab-demo/docs/attribute.pdf"
                ).equals(attribute.get("value"))
        );
        assertThat(attributes).anyMatch(attribute ->
            "periodRules".equals(attribute.get("trait_type"))
                && Map.of(
                    "startGranularity", "day",
                    "minimumNoticeHours", 6,
                    "allowCustomDateRange", true,
                    "minDurationDays", 1,
                    "maxDurationDays", 7,
                    "enforceDailyWindow", true
                ).equals(attribute.get("value"))
        );
    }

    @Test
    void findOwnedLabByUriReturnsExistingLabId() {
        when(walletService.getLabTokenUri(BigInteger.valueOf(4)))
            .thenReturn(Optional.of("https://lab.example.edu/lab-content/content/lab-demo/metadata.json"));

        Optional<BigInteger> existing = service.findOwnedLabByUri(
            "https://lab.example.edu/lab-content/content/lab-demo/metadata.json",
            List.of(BigInteger.valueOf(4), BigInteger.valueOf(5))
        );

        assertThat(existing).contains(BigInteger.valueOf(4));
    }

    @Test
    void unchangedOnChainLabComparisonPreservesRawRoundedPrice() {
        Diamond.LabBase current = new Diamond.LabBase(
            "https://lab.example.edu/lab-content/content/lab-demo/metadata.json",
            BigInteger.valueOf(8),
            "https://lab.example.edu/fmu",
            "BouncingBall.fmu",
            BigInteger.ZERO,
            BigInteger.ONE
        );

        assertThat(service.isOnChainLabUnchanged(
            current,
            "https://lab.example.edu/lab-content/content/lab-demo/metadata.json",
            BigInteger.valueOf(8),
            "https://lab.example.edu/fmu",
            "BouncingBall.fmu",
            BigInteger.ONE
        )).isTrue();

        assertThat(service.isOnChainLabUnchanged(
            current,
            "https://lab.example.edu/lab-content/content/lab-demo/metadata.json",
            BigInteger.valueOf(9),
            "https://lab.example.edu/fmu",
            "BouncingBall.fmu",
            BigInteger.ONE
        )).isFalse();
    }

    @Test
    void updatingOnlyMetadataConcurrencyDoesNotSubmitOnChainTransaction() throws Exception {
        String wallet = "0x1111111111111111111111111111111111111111";
        BigInteger labId = BigInteger.valueOf(7);
        String metadataUri = "https://lab.example.edu/lab-content/content/lab-concurrent/metadata.json";
        Diamond readonly = mock(Diamond.class);
        RemoteFunctionCall<Diamond.Lab> labCall = mockRemoteFunctionCall();
        Diamond.Lab current = new Diamond.Lab(
            labId,
            new Diamond.LabBase(
                metadataUri,
                BigInteger.valueOf(8),
                "https://lab.example.edu/fmu",
                "BouncingBall.fmu",
                BigInteger.ZERO,
                BigInteger.ONE
            )
        );
        when(institutionalWalletService.isConfigured()).thenReturn(true);
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(wallet);
        when(walletService.isLabProvider(wallet)).thenReturn(true);
        when(walletService.isLabOwnedByProvider(wallet, labId)).thenReturn(true);
        when(readonly.getLab(labId)).thenReturn(labCall);
        when(labCall.send()).thenReturn(current);
        doReturn(readonly).when(service).loadReadonlyDiamond();

        LabAdminPublishRequest request = new LabAdminPublishRequest(
            "full",
            true,
            null,
            Map.of(
                "contentId", "lab-concurrent",
                "name", "Concurrent FMU",
                "description", "FMU concurrency metadata",
                "attributes", List.of(Map.of(
                    "trait_type", "maxConcurrentUsers",
                    "value", 7
                ))
            ),
            BigInteger.valueOf(8),
            "https://lab.example.edu/fmu",
            "BouncingBall.fmu",
            1,
            null,
            null
        );

        var response = service.update(labId, request, "metadata-only-command");

        assertThat(response.action()).isEqualTo("metadataOnly");
        assertThat(response.transactionHash()).isNull();
        assertThat(response.status()).isEqualTo("offchain_updated");
        verify(service, org.mockito.Mockito.never()).loadWritableDiamond(org.mockito.ArgumentMatchers.anyString());
    }

    @Test
    void updateRejectsRevertedOnChainReceiptInsteadOfReportingSuccess() throws Exception {
        String wallet = "0x1111111111111111111111111111111111111111";
        BigInteger labId = BigInteger.valueOf(7);
        Diamond readonly = mock(Diamond.class);
        Diamond writable = mock(Diamond.class);
        RemoteFunctionCall<Diamond.Lab> labCall = mockRemoteFunctionCall();
        RemoteFunctionCall<TransactionReceipt> updateCall = mockRemoteFunctionCall();
        Diamond.Lab current = new Diamond.Lab(
            labId,
            new Diamond.LabBase(
                "https://lab.example.edu/lab-content/content/lab-demo/metadata.json",
                BigInteger.valueOf(8),
                "https://lab.example.edu/guacamole",
                "guac:id:1",
                BigInteger.ZERO,
                BigInteger.ZERO
            )
        );
        TransactionReceipt reverted = new TransactionReceipt();
        reverted.setStatus("0x0");
        reverted.setTransactionHash("0xreverted-update");

        when(institutionalWalletService.isConfigured()).thenReturn(true);
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(wallet);
        when(walletService.isLabProvider(wallet)).thenReturn(true);
        when(walletService.isLabOwnedByProvider(wallet, labId)).thenReturn(true);
        when(readonly.getLab(labId)).thenReturn(labCall);
        when(labCall.send()).thenReturn(current);
        when(writable.updateLab(
            eq(labId),
            org.mockito.ArgumentMatchers.anyString(),
            eq(BigInteger.valueOf(9)),
            eq("https://lab.example.edu/guacamole"),
            eq("guac:id:2"),
            eq(BigInteger.ZERO)
        )).thenReturn(updateCall);
        when(updateCall.send()).thenReturn(reverted);
        doReturn(readonly).when(service).loadReadonlyDiamond();
        doReturn(writable).when(service).loadWritableDiamond(org.mockito.ArgumentMatchers.anyString());

        LabAdminPublishRequest request = new LabAdminPublishRequest(
            "full",
            false,
            null,
            Map.of(
                "contentId", "lab-update-reverted",
                "name", "Updated lab",
                "description", "Updated metadata"
            ),
            BigInteger.valueOf(9),
            "https://lab.example.edu/guacamole",
            "guac:id:2",
            0,
            null,
            null
        );

        assertThatThrownBy(() -> service.update(labId, request, "update-reverted-command"))
            .isInstanceOf(IllegalStateException.class)
            .hasMessage("Lab update transaction was reverted");
    }

    @Test
    void unlistRejectsRevertedOnChainReceiptInsteadOfReportingSuccess() throws Exception {
        String wallet = "0x1111111111111111111111111111111111111111";
        BigInteger labId = BigInteger.valueOf(7);
        Diamond writable = mock(Diamond.class);
        RemoteFunctionCall<TransactionReceipt> unlistCall = mockRemoteFunctionCall();
        TransactionReceipt reverted = new TransactionReceipt();
        reverted.setStatus("0x0");
        reverted.setTransactionHash("0xreverted-unlist");

        when(institutionalWalletService.isConfigured()).thenReturn(true);
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(wallet);
        when(walletService.isLabProvider(wallet)).thenReturn(true);
        when(walletService.isLabOwnedByProvider(wallet, labId)).thenReturn(true);
        when(walletService.getLabTokenUri(labId)).thenReturn(Optional.of(
            "https://lab.example.edu/lab-content/content/lab-demo/metadata.json"
        ));
        when(writable.unlistLab(labId)).thenReturn(unlistCall);
        when(unlistCall.send()).thenReturn(reverted);
        doReturn(writable).when(service).loadWritableDiamond(org.mockito.ArgumentMatchers.anyString());

        assertThatThrownBy(() -> service.listLab(labId, false, "unlist-reverted-command"))
            .isInstanceOf(IllegalStateException.class)
            .hasMessage("Lab unlist transaction was reverted");
    }

    @Test
    void labAdminOperationKeyChangesPerCommandInstance() {
        String first = ReflectionTestUtils.invokeMethod(
            service, "operationKey", "list", BigInteger.valueOf(4), "list-command-1"
        );
        String retry = ReflectionTestUtils.invokeMethod(
            service, "operationKey", "list", BigInteger.valueOf(4), "list-command-1"
        );
        String next = ReflectionTestUtils.invokeMethod(
            service, "operationKey", "list", BigInteger.valueOf(4), "list-command-2"
        );

        assertThat(first).isEqualTo(retry);
        assertThat(next).isNotEqualTo(first);
    }

    @Test
    void creatorPucHashRequiresNonZeroBytes32() {
        String validHash = "0x" + "ab".repeat(32);

        assertThat((String) ReflectionTestUtils.invokeMethod(service, "requireCreatorPucHash", validHash))
            .isEqualTo(validHash);
        assertThat((String) ReflectionTestUtils.invokeMethod(service, "requireCreatorPucHash", "0x" + "AB".repeat(32)))
            .isEqualTo(validHash);

        assertThatThrownBy(() -> ReflectionTestUtils.invokeMethod(
            service, "requireCreatorPucHash", "0x" + "0".repeat(64)
        )).isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("non-zero");
        assertThatThrownBy(() -> ReflectionTestUtils.invokeMethod(
            service, "requireCreatorPucHash", "0x1234"
        )).isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("bytes32");
    }

    @Test
    void extractsCreatedLabIdFromTheSubmittedMintReceipt() {
        ReflectionTestUtils.setField(service, "contractAddress", "0x00000000000000000000000000000000000000aa");
        String providerWallet = "0x1111111111111111111111111111111111111111";
        Log transfer = new Log();
        transfer.setAddress("0x00000000000000000000000000000000000000AA");
        transfer.setTopics(Arrays.asList(
            "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
            "0x" + "0".repeat(64),
            "0x" + "0".repeat(24) + providerWallet.substring(2),
            "0x" + "0".repeat(63) + "2a"
        ));
        TransactionReceipt receipt = new TransactionReceipt();
        receipt.setLogs(List.of(transfer));

        assertThat(service.extractCreatedLabId(receipt, providerWallet)).isEqualTo(BigInteger.valueOf(42));
    }

    @Test
    void rejectsSuccessfulReceiptWithoutItsOwnMintTransfer() {
        ReflectionTestUtils.setField(service, "contractAddress", "0x00000000000000000000000000000000000000aa");
        TransactionReceipt receipt = new TransactionReceipt();
        receipt.setLogs(List.of());

        assertThatThrownBy(() -> service.extractCreatedLabId(
            receipt, "0x1111111111111111111111111111111111111111"
        )).isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("mint Transfer event");
    }

    @Test
    void ignoresForeignAndNonMintLogsWhenExtractingPublishedLabId() {
        String contractAddress = "0x00000000000000000000000000000000000000aa";
        String providerWallet = "0x1111111111111111111111111111111111111111";
        String providerTopic = "0x" + "0".repeat(24) + providerWallet.substring(2);
        String transferTopic = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
        ReflectionTestUtils.setField(service, "contractAddress", contractAddress);

        Log unrelatedContract = new Log();
        unrelatedContract.setAddress("0x00000000000000000000000000000000000000bb");
        unrelatedContract.setTopics(List.of(transferTopic, "0x" + "0".repeat(64), providerTopic, "0x2a"));
        Log incomplete = new Log();
        incomplete.setAddress(contractAddress);
        incomplete.setTopics(List.of(transferTopic));
        Log nonMintTransfer = new Log();
        nonMintTransfer.setAddress(contractAddress);
        nonMintTransfer.setTopics(List.of(
            transferTopic,
            "0x" + "0".repeat(63) + "1",
            providerTopic,
            "0x2a"
        ));
        Log transferToAnotherProvider = new Log();
        transferToAnotherProvider.setAddress(contractAddress);
        transferToAnotherProvider.setTopics(List.of(
            transferTopic,
            "0x" + "0".repeat(64),
            "0x" + "0".repeat(24) + "22".repeat(20),
            "0x2a"
        ));
        TransactionReceipt receipt = new TransactionReceipt();
        receipt.setLogs(List.of(unrelatedContract, incomplete, nonMintTransfer, transferToAnotherProvider));

        assertThatThrownBy(() -> service.extractCreatedLabId(receipt, providerWallet))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("mint Transfer event");
    }

    @Test
    void metadataPreflightReadsGeneratedGatewayDocumentBeforeListing() throws Exception {
        Path metadataFile = tempDir.resolve("lab-content/content/lab-demo/metadata.json");
        Files.createDirectories(metadataFile.getParent());
        new ObjectMapper().writeValue(metadataFile.toFile(), Map.of(
            "name", "Circuit Lab",
            "description", "Remote electronics lab",
            "image", "https://lab.example.edu/lab-content/content/lab-demo/images/cover.png"
        ));

        ReflectionTestUtils.invokeMethod(
            service,
            "preflightMetadataUri",
            "https://lab.example.edu/lab-content/content/lab-demo/metadata.json",
            "0xprovider",
            null
        );
    }

    @Test
    void metadataPreflightRejectsUnavailableExternalDocument() {
        when(labMetadataService.getLabMetadataForProvider(
            eq("0xprovider"),
            eq("https://metadata.example/lab.json")
        ))
            .thenThrow(new RuntimeException("upstream unavailable"));

        assertThatThrownBy(() -> ReflectionTestUtils.invokeMethod(
            service,
            "preflightMetadataUri",
            "https://metadata.example/lab.json",
            "0xprovider",
            null
        )).isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Metadata preflight failed");
    }

    @Test
    void metadataPreflightRejectsFmuWithoutDeclaredCapacity() {
        when(labMetadataService.getLabMetadataForProvider(
            eq("0xprovider"),
            eq("https://metadata.example/fmu.json"),
            eq(BigInteger.ONE)
        )).thenReturn(LabMetadata.builder().name("Incomplete FMU").build());

        assertThatThrownBy(() -> ReflectionTestUtils.invokeMethod(
            service,
            "preflightMetadataUri",
            "https://metadata.example/fmu.json",
            "0xprovider",
            BigInteger.ONE
        )).isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Metadata preflight failed");
    }

    @Test
    void publishRejectsInsecureGeneratedMetadataLinksBeforeLookingUpExistingLabs() {
        String wallet = "0x1111111111111111111111111111111111111111";
        String creatorHash = "0x" + "45".repeat(32);
        when(institutionalWalletService.isConfigured()).thenReturn(true);
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(wallet);
        when(walletService.isLabProvider(wallet)).thenReturn(true);
        ReflectionTestUtils.setField(service, "configuredCreatorPucHash", creatorHash);

        List<Map<String, Object>> unsafeLinks = List.of(
            Map.of("image", "http://assets.example/cover.png"),
            Map.of("images", List.of("http://assets.example/cover.png")),
            Map.of("docs", List.of("http://assets.example/manual.pdf"))
        );
        for (Map<String, Object> links : unsafeLinks) {
            Map<String, Object> metadata = new java.util.LinkedHashMap<>();
            metadata.put("contentId", "unsafe-links");
            metadata.put("name", "Unsafe links");
            metadata.put("description", "Generated metadata must use HTTPS links");
            metadata.put("maxConcurrentUsers", 4);
            metadata.putAll(links);
            var request = new LabAdminPublishRequest(
                "full", false, null, metadata, BigInteger.ZERO,
                "https://lab.example.edu/fmu", "BouncingBall.fmu", 1, false, creatorHash
            );

            assertThatThrownBy(() -> service.publish(request, "unsafe-metadata-command"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("HTTPS URL");
        }

        verify(walletService, never()).getLabsOwnedByProvider(wallet);
    }

    @Test
    void publishReturnsTheExistingOwnedLabForDuplicateGeneratedMetadata() throws Exception {
        String wallet = "0x1111111111111111111111111111111111111111";
        String creatorHash = "0x" + "45".repeat(32);
        BigInteger existingLabId = BigInteger.valueOf(42);
        String metadataUri = "https://lab.example.edu/lab-content/content/reused-lab/metadata.json";
        when(institutionalWalletService.isConfigured()).thenReturn(true);
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(wallet);
        when(walletService.isLabProvider(wallet)).thenReturn(true);
        when(walletService.getLabsOwnedByProvider(wallet)).thenReturn(List.of(existingLabId));
        when(walletService.getLabTokenUri(existingLabId)).thenReturn(Optional.of(metadataUri));
        ReflectionTestUtils.setField(service, "configuredCreatorPucHash", creatorHash);

        var request = new LabAdminPublishRequest(
            "full", false, null,
            Map.of(
                "contentId", "reused-lab",
                "name", "Existing lab",
                "description", "Same generated document",
                "maxConcurrentUsers", 4
            ),
            BigInteger.valueOf(5), "https://lab.example.edu/fmu", "BouncingBall.fmu", 1, false, creatorHash
        );

        var response = service.publish(request, "duplicate-publish-command");

        assertThat(response.success()).isTrue();
        assertThat(response.action()).isEqualTo("existingLab");
        assertThat(response.transactionHash()).isNull();
        assertThat(response.status()).isEqualTo("already_exists");
        assertThat(response.labId()).isEqualTo(existingLabId);
        assertThat(response.metadataUrl()).isEqualTo(metadataUri);
        verify(service, never()).loadWritableDiamond(any(String.class));
    }

    @Test
    void institutionNamesAreTrimmedDeduplicatedAndUnavailableLookupsFailClosed() throws Exception {
        String institution = "0x2222222222222222222222222222222222222222";
        Diamond diamond = mock(Diamond.class);
        RemoteFunctionCall<String[]> organizationsCall = mockRemoteFunctionCall();
        when(diamond.getRegisteredSchacHomeOrganizations(institution)).thenReturn(organizationsCall);
        when(organizationsCall.send()).thenReturn(new String[] {"  example.edu ", "", null, "example.edu", "pucv.cl"});

        assertThat((String) ReflectionTestUtils.invokeMethod(service, "resolveInstitutionName", diamond, institution))
            .isEqualTo("example.edu, pucv.cl");
        assertThat((String) ReflectionTestUtils.invokeMethod(service, "resolveInstitutionName", diamond, null)).isNull();
        assertThat((String) ReflectionTestUtils.invokeMethod(
            service, "resolveInstitutionName", diamond, "0x0000000000000000000000000000000000000000"
        )).isNull();

        when(organizationsCall.send()).thenThrow(new IllegalStateException("RPC unavailable"));
        assertThat((String) ReflectionTestUtils.invokeMethod(service, "resolveInstitutionName", diamond, institution))
            .isNull();
    }

    @Test
    void gatewayScopeEnforcesAuthenticatedAndInstitutionWideBoundaries() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(
            LabAdminGatewayScope.REQUEST_ATTRIBUTE,
            LabAdminGatewayScope.forGateway("gateway-a.example.edu")
        );
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
        try {
            assertThat((String) ReflectionTestUtils.invokeMethod(service, "resolveGatewayScope", (Object) null))
                .isEqualTo("gateway-a.example.edu");
            assertThatThrownBy(() -> ReflectionTestUtils.invokeMethod(
                service, "resolveGatewayScope", "gateway-b.example.edu"
            )).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("does not match");

            request.setAttribute(
                LabAdminGatewayScope.REQUEST_ATTRIBUTE,
                LabAdminGatewayScope.forGateway("")
            );
            assertThatThrownBy(() -> ReflectionTestUtils.invokeMethod(service, "resolveGatewayScope", (Object) null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Invalid gateway scope");

            request.setAttribute(
                LabAdminGatewayScope.REQUEST_ATTRIBUTE,
                LabAdminGatewayScope.forInstitution()
            );
            assertThat((String) ReflectionTestUtils.invokeMethod(service, "resolveGatewayScope", (Object) null)).isNull();
            assertThat((String) ReflectionTestUtils.invokeMethod(
                service, "resolveGatewayScope", "gateway-b.example.edu"
            )).isEqualTo("gateway-b.example.edu");
        } finally {
            RequestContextHolder.resetRequestAttributes();
        }
    }

    @Test
    void actionableReservationListingReturnsAnEmptyPageWithoutChainCallsWhenProviderOwnsNoLabs() throws Exception {
        String wallet = "0x1111111111111111111111111111111111111111";
        when(institutionalWalletService.isConfigured()).thenReturn(true);
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(wallet);
        when(walletService.isLabProvider(wallet)).thenReturn(true);
        when(walletService.getLabsOwnedByProvider(wallet)).thenReturn(List.of());
        Diamond readonly = mock(Diamond.class);
        doReturn(readonly).when(service).loadReadonlyDiamond();

        Map<String, Object> response = service.listActionableReservations();

        assertThat(response.get("success")).isEqualTo(true);
        assertThat(response.get("view")).isEqualTo("actionable");
        assertThat(response.get("reservations")).isEqualTo(List.of());
        assertThat(response.get("hasMore")).isEqualTo(false);
        assertThat(response.get("rpcBudgetExhausted")).isEqualTo(false);
        Map<?, ?> pagination = (Map<?, ?>) response.get("pagination");
        assertThat(pagination.get("offset")).isEqualTo(0);
        assertThat(pagination.get("limit")).isEqualTo(100);
        assertThat(pagination.get("returned")).isEqualTo(0);
        assertThat(pagination.get("nextOffset")).isEqualTo(0);
        assertThat(pagination.get("hasMore")).isEqualTo(false);
        assertThat(pagination.get("rpcCalls")).isEqualTo(0);
        verifyNoInteractions(readonly);
    }

    @Test
    void gatewayUploadsUseSeparateStorageNamespaces() throws Exception {
        MockMultipartFile file = new MockMultipartFile(
            "file", "manual.pdf", "application/pdf", "%PDF-1.7".getBytes(StandardCharsets.UTF_8)
        );
        MockHttpServletRequest request = new MockHttpServletRequest();
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
        try {
            request.setAttribute(
                LabAdminGatewayScope.REQUEST_ATTRIBUTE,
                LabAdminGatewayScope.forGateway("gateway-a.example.edu")
            );
            var gatewayA = service.saveAsset("shared-lab", "docs", file);
            request.setAttribute(
                LabAdminGatewayScope.REQUEST_ATTRIBUTE,
                LabAdminGatewayScope.forGateway("gateway-b.example.edu")
            );
            var gatewayB = service.saveAsset("shared-lab", "docs", file);

            assertThat(gatewayA.path()).isNotEqualTo(gatewayB.path());
            assertThat(gatewayA.path()).contains("/content/gw-").contains("-shared-lab/docs/");
            assertThat(gatewayB.path()).contains("/content/gw-").contains("-shared-lab/docs/");
            assertThat(Files.exists(tempDir.resolve("lab-content").resolve(gatewayA.path().substring(1)))).isTrue();
            assertThat(Files.exists(tempDir.resolve("lab-content").resolve(gatewayB.path().substring(1)))).isTrue();
        } finally {
            RequestContextHolder.resetRequestAttributes();
        }
    }

    @Test
    void reservationStatusDescriptionsCoverKnownAndFutureContractValues() {
        assertThat((String) ReflectionTestUtils.invokeMethod(service, "describeReservationStatus", (Object) null))
            .isEqualTo("UNKNOWN");
        assertThat((String) ReflectionTestUtils.invokeMethod(service, "describeReservationStatus", BigInteger.ZERO))
            .isEqualTo("PENDING");
        assertThat((String) ReflectionTestUtils.invokeMethod(service, "describeReservationStatus", BigInteger.ONE))
            .isEqualTo("CONFIRMED");
        assertThat((String) ReflectionTestUtils.invokeMethod(service, "describeReservationStatus", BigInteger.TWO))
            .isEqualTo("ACCESS_AUTHORIZED");
        assertThat((String) ReflectionTestUtils.invokeMethod(
            service, "describeReservationStatus", BigInteger.valueOf(3)
        )).isEqualTo("COLLECTED");
        assertThat((String) ReflectionTestUtils.invokeMethod(
            service, "describeReservationStatus", BigInteger.valueOf(4)
        )).isEqualTo("CANCELLED");
        assertThat((String) ReflectionTestUtils.invokeMethod(
            service, "describeReservationStatus", BigInteger.valueOf(9)
        )).isEqualTo("UNKNOWN(9)");
    }

    @Test
    void existingLabPreflightUsesTheOnChainResourceTypeAndRejectsMissingValues() throws Exception {
        BigInteger labId = BigInteger.valueOf(9);
        Diamond readonly = mock(Diamond.class);
        RemoteFunctionCall<Diamond.Lab> labCall = mockRemoteFunctionCall();
        doReturn(readonly).when(service).loadReadonlyDiamond();
        when(readonly.getLab(labId)).thenReturn(labCall);
        when(labCall.send()).thenReturn(new Diamond.Lab(
            labId,
            new Diamond.LabBase(
                "https://lab.example.edu/metadata.json",
                BigInteger.ONE,
                "https://lab.example.edu/fmu",
                "BouncingBall.fmu",
                BigInteger.ZERO,
                BigInteger.ONE
            )
        ));

        assertThat((BigInteger) ReflectionTestUtils.invokeMethod(service, "resolveOnChainResourceType", labId))
            .isEqualTo(BigInteger.ONE);

        when(labCall.send()).thenReturn(null);
        assertThatThrownBy(() -> ReflectionTestUtils.invokeMethod(service, "resolveOnChainResourceType", labId))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("resource type is unavailable");
        when(labCall.send()).thenReturn(new Diamond.Lab(labId, null));
        assertThatThrownBy(() -> ReflectionTestUtils.invokeMethod(service, "resolveOnChainResourceType", labId))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("resource type is unavailable");
        when(labCall.send()).thenReturn(new Diamond.Lab(
            labId,
            new Diamond.LabBase(
                "https://lab.example.edu/metadata.json",
                BigInteger.ONE,
                "https://lab.example.edu/fmu",
                "BouncingBall.fmu",
                BigInteger.ZERO,
                null
            )
        ));
        assertThatThrownBy(() -> ReflectionTestUtils.invokeMethod(service, "resolveOnChainResourceType", labId))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("resource type is unavailable");
    }

    @Test
    void quickMetadataRequiresHttpsOrTheConfiguredGatewayUrl() {
        assertThat((String) ReflectionTestUtils.invokeMethod(
            service, "requireHttpsUrl", "https://metadata.example/lab.json", "metadataUrl"
        )).isEqualTo("https://metadata.example/lab.json");
        assertThat((String) ReflectionTestUtils.invokeMethod(
            service, "requireHttpsUrl", "https://lab.example.edu/lab-content/metadata.json", "metadataUrl"
        )).isEqualTo("https://lab.example.edu/lab-content/metadata.json");
        assertThatThrownBy(() -> ReflectionTestUtils.invokeMethod(
            service, "requireHttpsUrl", "http://metadata.example/lab.json", "metadataUrl"
        )).isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("must be an HTTPS URL");
    }

    @Test
    void generatedFmuMetadataRequiresDeclaredCapacity() {
        Map<String, Object> metadata = Map.of(
            "name", "Incomplete FMU",
            "description", "Missing capacity"
        );

        assertThatThrownBy(() -> ReflectionTestUtils.invokeMethod(
            service,
            "validateGeneratedMetadataCapacity",
            metadata,
            BigInteger.ONE
        )).isInstanceOf(IllegalArgumentException.class)
            .hasMessage("maxConcurrentUsers is required for FMU resources");
    }

    @Test
    void publicationRequiresAStableIdempotencyKey() {
        assertThatThrownBy(() -> service.publish(null))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Idempotency-Key is required");
    }

    @Test
    void publishWritesGeneratedMetadataAndReturnsTheMintedLabFromItsOwnReceipt() throws Exception {
        String wallet = "0x1111111111111111111111111111111111111111";
        String contractAddress = "0x00000000000000000000000000000000000000aa";
        String creatorHash = "0x" + "45".repeat(32);
        BigInteger price = BigInteger.valueOf(12);
        BigInteger resourceType = BigInteger.ONE;
        Diamond writable = mock(Diamond.class);
        RemoteFunctionCall<TransactionReceipt> addCall = mockRemoteFunctionCall();
        TransactionReceipt receipt = new TransactionReceipt();
        receipt.setStatus("0x1");
        receipt.setTransactionHash("0xpublished");
        Log transfer = new Log();
        transfer.setAddress(contractAddress);
        transfer.setTopics(Arrays.asList(
            "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
            "0x" + "0".repeat(64),
            "0x" + "0".repeat(24) + wallet.substring(2),
            "0x" + "0".repeat(62) + "2a"
        ));
        receipt.setLogs(List.of(transfer));

        when(institutionalWalletService.isConfigured()).thenReturn(true);
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(wallet);
        when(walletService.isLabProvider(wallet)).thenReturn(true);
        when(walletService.getLabsOwnedByProvider(wallet)).thenReturn(List.of());
        when(writable.addLabWithPucHash(
            any(String.class), eq(price), eq("https://lab.example.edu/fmu"), eq("BouncingBall.fmu"),
            eq(resourceType), eq(creatorHash)
        )).thenReturn(addCall);
        when(addCall.send()).thenReturn(receipt);
        doReturn(writable).when(service).loadWritableDiamond(any(String.class));
        ReflectionTestUtils.setField(service, "contractAddress", contractAddress);

        LabAdminPublishRequest request = new LabAdminPublishRequest(
            "full",
            false,
            null,
            Map.of(
                "contentId", "published-fmu",
                "name", "Published FMU",
                "description", "A generated metadata publication",
                "maxConcurrentUsers", 4
            ),
            price,
            "https://lab.example.edu/fmu",
            "BouncingBall.fmu",
            1,
            false,
            creatorHash
        );

        var response = service.publish(request, "publish-fmu-command");

        assertThat(response.success()).isTrue();
        assertThat(response.action()).isEqualTo("addLabWithPucHash");
        assertThat(response.labId()).isEqualTo(BigInteger.valueOf(42));
        assertThat(response.metadataUrl()).isEqualTo(
            "https://lab.example.edu/lab-content/content/published-fmu/metadata.json"
        );
        assertThat(Files.readString(tempDir.resolve("lab-content/content/published-fmu/metadata.json")))
            .contains("Published FMU", "maxConcurrentUsers", "4");
        verify(service).loadWritableDiamond("lab-admin:publish:request:publish-fmu-command");
    }

    @Test
    void reservationCancellationRequiresABytes32Key() {
        assertThatThrownBy(() -> service.cancelReservation("0x1234", 7, "cancel-command-1"))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("reservationKey must be a 0x-prefixed bytes32 value");
    }

    @Test
    void reservationCancellationRequiresAValidReasonAndIdempotencyKey() {
        String reservationKey = "0x" + "ab".repeat(32);

        assertThatThrownBy(() -> service.cancelReservation(reservationKey, 0, "cancel-command-1"))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("reasonCode must be between 1 and 255");
        assertThatThrownBy(() -> service.cancelReservation(reservationKey, 7, null))
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Idempotency-Key is required");
    }

    @Test
    void deletionPreparesDurableHandoffBeforeSendingOnChainTransaction() throws Exception {
        BigInteger labId = BigInteger.valueOf(7);
        String wallet = "0x1111111111111111111111111111111111111111";
        String metadataUri = "https://lab.example.edu/lab-content/content/lab-demo/metadata.json";
        Diamond writable = mock(Diamond.class);
        RemoteFunctionCall<TransactionReceipt> deleteCall = mockRemoteFunctionCall();
        TransactionReceipt receipt = new TransactionReceipt();
        receipt.setStatus("0x1");
        receipt.setTransactionHash("0xdelete");

        when(institutionalWalletService.isConfigured()).thenReturn(true);
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(wallet);
        when(walletService.isLabProvider(wallet)).thenReturn(true);
        when(walletService.isLabOwnedByProvider(wallet, labId)).thenReturn(true);
        when(walletService.getLabTokenUri(labId)).thenReturn(Optional.of(metadataUri));
        when(writable.deleteLab(labId)).thenReturn(deleteCall);
        when(deleteCall.send()).thenReturn(receipt);
        doReturn(writable).when(service).loadWritableDiamond(org.mockito.ArgumentMatchers.anyString());
        doNothing().when(contentRetentionService).prepareDeletion(
            eq(labId), eq(metadataUri), eq("lab-admin:delete:7:delete-command-1")
        );
        doNothing().when(contentRetentionService).completeDeletion(labId, metadataUri, "0xdelete");

        service.deleteLab(labId, "delete-command-1");

        var order = org.mockito.Mockito.inOrder(contentRetentionService, writable);
        order.verify(contentRetentionService).prepareDeletion(
            labId, metadataUri, "lab-admin:delete:7:delete-command-1"
        );
        order.verify(writable).deleteLab(labId);
        order.verify(contentRetentionService).completeDeletion(labId, metadataUri, "0xdelete");
    }

    @Test
    void deletionDoesNotReachChainWhenDurableHandoffCannotBePrepared() throws Exception {
        BigInteger labId = BigInteger.valueOf(7);
        String wallet = "0x1111111111111111111111111111111111111111";
        String metadataUri = "https://lab.example.edu/lab-content/content/lab-demo/metadata.json";

        when(institutionalWalletService.isConfigured()).thenReturn(true);
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(wallet);
        when(walletService.isLabProvider(wallet)).thenReturn(true);
        when(walletService.isLabOwnedByProvider(wallet, labId)).thenReturn(true);
        when(walletService.getLabTokenUri(labId)).thenReturn(Optional.of(metadataUri));
        doThrow(new IllegalStateException("deletion outbox unavailable"))
            .when(contentRetentionService).prepareDeletion(
                eq(labId), eq(metadataUri), eq("lab-admin:delete:7:delete-command-1")
            );

        assertThatThrownBy(() -> service.deleteLab(labId, "delete-command-1"))
            .isInstanceOf(IllegalStateException.class)
            .hasMessage("deletion outbox unavailable");

        verify(service, org.mockito.Mockito.never()).loadWritableDiamond(org.mockito.ArgumentMatchers.anyString());
    }

    @Test
    void ambiguousBroadcastIsRecordedAndIsNotCancelled() throws Exception {
        BigInteger labId = BigInteger.valueOf(7);
        String wallet = "0x1111111111111111111111111111111111111111";
        String metadataUri = "https://lab.example.edu/lab-content/content/lab-demo/metadata.json";
        Diamond writable = mock(Diamond.class);
        RemoteFunctionCall<TransactionReceipt> deleteCall = mockRemoteFunctionCall();

        when(institutionalWalletService.isConfigured()).thenReturn(true);
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(wallet);
        when(walletService.isLabProvider(wallet)).thenReturn(true);
        when(walletService.isLabOwnedByProvider(wallet, labId)).thenReturn(true);
        when(walletService.getLabTokenUri(labId)).thenReturn(Optional.of(metadataUri));
        when(writable.deleteLab(labId)).thenReturn(deleteCall);
        doThrow(new java.io.IOException("RPC timeout after broadcast")).when(deleteCall).send();
        doReturn(writable).when(service).loadWritableDiamond(org.mockito.ArgumentMatchers.anyString());
        doNothing().when(contentRetentionService).prepareDeletion(
            eq(labId), eq(metadataUri), eq("lab-admin:delete:7:delete-command-1")
        );

        assertThatThrownBy(() -> service.deleteLab(labId, "delete-command-1"))
            .isInstanceOf(java.io.IOException.class)
            .hasMessage("RPC timeout after broadcast");

        verify(contentRetentionService).markBroadcastUnknown(
            labId, "lab-admin:delete:7:delete-command-1", "RPC timeout after broadcast"
        );
        verify(contentRetentionService, org.mockito.Mockito.never()).cancelPreparedDeletion(labId);
    }

    @Test
    void listsFutureProviderReservationsWithCreditValues() throws Exception {
        String wallet = "0x1111111111111111111111111111111111111111";
        String institution = "0x3333333333333333333333333333333333333333";
        BigInteger labId = BigInteger.valueOf(7);
        byte[] key = Numeric.hexStringToByteArray("0x" + "ab".repeat(32));
        long now = System.currentTimeMillis() / 1000;
        String metadataUri = "https://lab.example.edu/lab-content/content/lab-demo/metadata.json";
        Diamond.Reservation reservation = new Diamond.Reservation(
            labId,
            "0x2222222222222222222222222222222222222222",
            BigInteger.valueOf(25_000_000),
            wallet,
            BigInteger.ONE,
            BigInteger.valueOf(now + 3600),
            BigInteger.valueOf(now + 7200),
            BigInteger.ZERO,
            BigInteger.ZERO,
            institution,
            institution,
            BigInteger.valueOf(20_000_000)
        );
        Diamond diamond = mock(Diamond.class);
        Diamond.Lab lab = new Diamond.Lab(
            labId,
            new Diamond.LabBase(
                metadataUri,
                BigInteger.valueOf(25_000_000),
                "https://lab.example.edu/fmu",
                "BouncingBall.fmu",
                BigInteger.ZERO,
                BigInteger.ONE
            )
        );
        RemoteFunctionCall<BigInteger> count = mockRemoteFunctionCall();
        RemoteFunctionCall<byte[]> keyCall = mockRemoteFunctionCall();
        RemoteFunctionCall<Diamond.ReservationKeyPage> pageCall = mockRemoteFunctionCall();
        RemoteFunctionCall<Diamond.Reservation> reservationCall = mockRemoteFunctionCall();
        RemoteFunctionCall<Diamond.Lab> labCall = mockRemoteFunctionCall();
        RemoteFunctionCall<Boolean> sessionStartedCall = mockRemoteFunctionCall();
        RemoteFunctionCall<String[]> institutionCall = mockRemoteFunctionCall();
        when(institutionalWalletService.isConfigured()).thenReturn(true);
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(wallet);
        when(walletService.isLabProvider(wallet)).thenReturn(true);
        when(walletService.getLabsOwnedByProvider(wallet)).thenReturn(List.of(labId));
        when(diamond.getReservationsOfToken(labId)).thenReturn(count);
        when(count.send()).thenReturn(BigInteger.ONE);
        when(diamond.getReservationOfTokenByIndex(labId, BigInteger.ZERO)).thenReturn(keyCall);
        when(keyCall.send()).thenReturn(key);
        when(diamond.getReservationsOfTokenPaginated(eq(labId), any(BigInteger.class), eq(BigInteger.valueOf(100))))
            .thenReturn(pageCall);
        when(pageCall.send()).thenReturn(new Diamond.ReservationKeyPage(List.of(key), BigInteger.ONE));
        when(diamond.getReservation(key)).thenReturn(reservationCall);
        when(reservationCall.send()).thenReturn(reservation);
        when(diamond.hasReservationSessionStarted(org.mockito.ArgumentMatchers.any(byte[].class)))
            .thenReturn(sessionStartedCall);
        when(sessionStartedCall.send()).thenReturn(false);
        when(diamond.getLab(labId)).thenReturn(labCall);
        when(labCall.send()).thenReturn(lab);
        when(labMetadataService.getLabMetadataForLab(eq(labId))).thenReturn(
            LabMetadata.builder().name("Circuit Lab").build()
        );
        when(diamond.getRegisteredSchacHomeOrganizations(institution)).thenReturn(institutionCall);
        when(institutionCall.send()).thenReturn(new String[] {"UNED"});
        doReturn(diamond).when(service).loadReadonlyDiamond();

        Map<String, Object> response = service.listUpcomingReservations();

        assertThat(response.get("count")).isEqualTo(1);
        List<?> reservations = (List<?>) response.get("reservations");
        assertThat(reservations).hasSize(1);
        LabAdminReservation listed = (LabAdminReservation) reservations.get(0);
        assertThat(listed.priceCredits()).isEqualTo("2.5");
        assertThat(listed.providerShareCredits()).isEqualTo("2");
        assertThat(listed.labName()).isEqualTo("Circuit Lab");
        assertThat(listed.institutionName()).isEqualTo("UNED");
        assertThat(listed.institutionAddress()).isEqualTo(institution);
        assertThat(listed.cancellable()).isTrue();
        assertThat(listed.cancellationOptions()).extracting(option -> option.reasonCode())
            .containsExactly(1, 6, 7, 8);

        Map<String, Object> actionable = service.listActionableReservations();
        assertThat(actionable.get("view")).isEqualTo("actionable");
        assertThat(actionable.get("count")).isEqualTo(1);
    }

    @Test
    void usesOnChainReservationPagesAndReturnsAResumeCursor() throws Exception {
        String wallet = "0x1111111111111111111111111111111111111111";
        String institution = "0x3333333333333333333333333333333333333333";
        BigInteger labId = BigInteger.valueOf(7);
        byte[] key = Numeric.hexStringToByteArray("0x" + "ab".repeat(32));
        long now = System.currentTimeMillis() / 1000;
        Diamond.Reservation reservation = new Diamond.Reservation(
            labId,
            "0x2222222222222222222222222222222222222222",
            BigInteger.valueOf(25_000_000),
            wallet,
            BigInteger.ONE,
            BigInteger.valueOf(now + 3600),
            BigInteger.valueOf(now + 7200),
            BigInteger.ZERO,
            BigInteger.ZERO,
            institution,
            institution,
            BigInteger.valueOf(20_000_000)
        );
        Diamond diamond = mock(Diamond.class);
        RemoteFunctionCall<Diamond.ReservationKeyPage> pageCall = mockRemoteFunctionCall();
        RemoteFunctionCall<Diamond.Reservation> reservationCall = mockRemoteFunctionCall();
        RemoteFunctionCall<Diamond.Lab> labCall = mockRemoteFunctionCall();
        RemoteFunctionCall<Boolean> sessionStartedCall = mockRemoteFunctionCall();
        RemoteFunctionCall<String[]> institutionCall = mockRemoteFunctionCall();
        Diamond.Lab lab = new Diamond.Lab(labId, new Diamond.LabBase(
            "https://lab.example.edu/metadata.json",
            BigInteger.valueOf(25_000_000),
            "https://lab.example.edu/access",
            "resource",
            BigInteger.ZERO,
            BigInteger.ZERO
        ));

        when(institutionalWalletService.isConfigured()).thenReturn(true);
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(wallet);
        when(walletService.isLabProvider(wallet)).thenReturn(true);
        when(walletService.getLabsOwnedByProvider(wallet)).thenReturn(List.of(labId));
        List<byte[]> firstPageKeys = java.util.stream.Stream.generate(() -> key).limit(100).toList();
        when(diamond.getReservationsOfTokenPaginated(eq(labId), any(BigInteger.class), eq(BigInteger.valueOf(100))))
            .thenReturn(pageCall);
        when(pageCall.send()).thenReturn(new Diamond.ReservationKeyPage(firstPageKeys, BigInteger.valueOf(501)));
        when(diamond.getReservation(key)).thenReturn(reservationCall);
        when(reservationCall.send()).thenReturn(reservation);
        when(diamond.hasReservationSessionStarted(any(byte[].class))).thenReturn(sessionStartedCall);
        when(sessionStartedCall.send()).thenReturn(false);
        when(diamond.getLab(labId)).thenReturn(labCall);
        when(labCall.send()).thenReturn(lab);
        when(labMetadataService.getLabMetadataForLab(eq(labId))).thenReturn(
            LabMetadata.builder().name("Circuit Lab").build()
        );
        when(diamond.getRegisteredSchacHomeOrganizations(institution)).thenReturn(institutionCall);
        when(institutionCall.send()).thenReturn(new String[] {"UNED"});
        doReturn(diamond).when(service).loadReadonlyDiamond();

        Map<String, Object> firstPage = service.listActionableReservations(0, 100);
        assertThat(firstPage).doesNotContainKey("totalCount");
        assertThat(firstPage.get("count")).isEqualTo(100);
        assertThat(firstPage.get("hasMore")).isEqualTo(true);
        assertThat(firstPage.get("nextOffset")).isEqualTo(100);
        assertThat(firstPage.get("nextCursor")).isEqualTo(firstPage.get("pagination") instanceof Map<?, ?> pagination
            ? pagination.get("nextCursor")
            : null);
        String nextCursor = (String) firstPage.get("nextCursor");
        Map<String, Object> secondPage = service.listActionableReservations(100, 100, nextCursor);
        assertThat(secondPage.get("count")).isEqualTo(100);
        assertThat(secondPage.get("offset")).isEqualTo(100);
        verify(diamond).getReservationsOfTokenPaginated(labId, BigInteger.ZERO, BigInteger.valueOf(100));
        verify(diamond).getReservationsOfTokenPaginated(labId, BigInteger.valueOf(100), BigInteger.valueOf(100));
        verify(diamond, org.mockito.Mockito.never()).getReservationsOfToken(labId);
        verify(diamond, org.mockito.Mockito.never()).getReservationOfTokenByIndex(eq(labId), any(BigInteger.class));

        ReflectionTestUtils.setField(service, "actionableReservationsRpcBudget", 1);
        Map<String, Object> budgetLimited = service.listActionableReservations(0, 100);
        assertThat(budgetLimited.get("count")).isEqualTo(0);
        assertThat(budgetLimited.get("rpcBudgetExhausted")).isEqualTo(true);
        assertThat(budgetLimited.get("hasMore")).isEqualTo(true);
        assertThat(budgetLimited.get("nextCursor")).isNotNull();
    }

    @Test
    void actionableReservationsOnlyIncludesLabsAssignedToRequestedGateway() throws Exception {
        String wallet = "0x1111111111111111111111111111111111111111";
        BigInteger localLabId = BigInteger.valueOf(7);
        BigInteger remoteLabId = BigInteger.valueOf(8);
        Diamond diamond = mock(Diamond.class);
        RemoteFunctionCall<Diamond.Lab> localLabCall = mockRemoteFunctionCall();
        RemoteFunctionCall<Diamond.Lab> remoteLabCall = mockRemoteFunctionCall();
        RemoteFunctionCall<Diamond.ReservationKeyPage> localPageCall = mockRemoteFunctionCall();

        when(institutionalWalletService.isConfigured()).thenReturn(true);
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(wallet);
        when(walletService.isLabProvider(wallet)).thenReturn(true);
        when(walletService.getLabsOwnedByProvider(wallet)).thenReturn(List.of(localLabId, remoteLabId));
        when(diamond.getLab(localLabId)).thenReturn(localLabCall);
        when(diamond.getLab(remoteLabId)).thenReturn(remoteLabCall);
        when(localLabCall.send()).thenReturn(new Diamond.Lab(localLabId, new Diamond.LabBase(
            "https://gateway-a.example.edu/lab-content/metadata.json",
            BigInteger.ONE,
            "https://gateway-a.example.edu/guacamole",
            "guac:id:local",
            BigInteger.ZERO,
            BigInteger.ZERO
        )));
        when(remoteLabCall.send()).thenReturn(new Diamond.Lab(remoteLabId, new Diamond.LabBase(
            "https://gateway-b.example.edu/lab-content/metadata.json",
            BigInteger.ONE,
            "https://gateway-b.example.edu/guacamole",
            "guac:id:remote",
            BigInteger.ZERO,
            BigInteger.ZERO
        )));
        when(diamond.getReservationsOfTokenPaginated(
            eq(localLabId), eq(BigInteger.ZERO), eq(BigInteger.valueOf(100))
        )).thenReturn(localPageCall);
        when(localPageCall.send()).thenReturn(new Diamond.ReservationKeyPage(
            List.<byte[]>of(), BigInteger.ZERO
        ));
        doReturn(diamond).when(service).loadReadonlyDiamond();

        Map<String, Object> response = service.listActionableReservations(
            "gateway-a.example.edu", 0, 100, null
        );

        assertThat(response.get("count")).isEqualTo(0);
        verify(diamond).getReservationsOfTokenPaginated(
            localLabId, BigInteger.ZERO, BigInteger.valueOf(100)
        );
        verify(diamond, org.mockito.Mockito.never()).getReservationsOfTokenPaginated(
            eq(remoteLabId), any(BigInteger.class), eq(BigInteger.valueOf(100))
        );
    }

    @Test
    void cancellationRejectsReservationAssignedToAnotherGateway() throws Exception {
        String wallet = "0x1111111111111111111111111111111111111111";
        BigInteger labId = BigInteger.valueOf(7);
        String keyHex = "0x" + "cd".repeat(32);
        long now = System.currentTimeMillis() / 1000;
        Diamond.Reservation reservation = new Diamond.Reservation(
            labId,
            "0x2222222222222222222222222222222222222222",
            BigInteger.valueOf(25_000_000),
            wallet,
            BigInteger.ONE,
            BigInteger.valueOf(now + 3600),
            BigInteger.valueOf(now + 7200),
            BigInteger.ZERO,
            BigInteger.ZERO,
            wallet,
            wallet,
            BigInteger.valueOf(20_000_000)
        );
        Diamond readonly = mock(Diamond.class);
        RemoteFunctionCall<Diamond.Reservation> reservationCall = mockRemoteFunctionCall();
        RemoteFunctionCall<Diamond.Lab> labCall = mockRemoteFunctionCall();
        when(institutionalWalletService.isConfigured()).thenReturn(true);
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(wallet);
        when(walletService.isLabProvider(wallet)).thenReturn(true);
        when(walletService.isLabOwnedByProvider(wallet, labId)).thenReturn(true);
        when(readonly.getReservation(any(byte[].class))).thenReturn(reservationCall);
        when(reservationCall.send()).thenReturn(reservation);
        when(readonly.getLab(labId)).thenReturn(labCall);
        when(labCall.send()).thenReturn(new Diamond.Lab(labId, new Diamond.LabBase(
            "https://gateway-b.example.edu/lab-content/metadata.json",
            BigInteger.ONE,
            "https://gateway-b.example.edu/guacamole",
            "guac:id:remote",
            BigInteger.ZERO,
            BigInteger.ZERO
        )));
        doReturn(readonly).when(service).loadReadonlyDiamond();

        assertThatThrownBy(() -> service.cancelReservation(
            keyHex, 7, "cancel-command-1", "gateway-a.example.edu"
        ))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("not assigned to this gateway");
    }

    @Test
    void providerServiceFailureOptionIsExposedForStartedReservationWithinGrace() {
        long now = System.currentTimeMillis() / 1000;
        Diamond.Reservation reservation = new Diamond.Reservation(
            BigInteger.valueOf(7),
            "0x2222222222222222222222222222222222222222",
            BigInteger.valueOf(25_000_000),
            "0x1111111111111111111111111111111111111111",
            BigInteger.valueOf(2),
            BigInteger.valueOf(now - 600),
            BigInteger.valueOf(now + 3_000),
            BigInteger.ZERO,
            BigInteger.ZERO,
            "0x3333333333333333333333333333333333333333",
            "0x3333333333333333333333333333333333333333",
            BigInteger.valueOf(20_000_000)
        );

        List<LabAdminCancellationOption> options = ReflectionTestUtils.invokeMethod(
            service, "providerCancellationOptions", reservation, now, Boolean.FALSE
        );

        assertThat(options).singleElement().satisfies(option -> {
            assertThat(option.reasonCode()).isEqualTo(8);
            assertThat(option.deadline()).isEqualTo(now + 3_000 + 86_400);
            assertThat(option.reputationPenalty()).isEqualTo(-3);
        });
    }

    @Test
    void providerServiceFailureOptionIsNotExposedWhenSessionStartedOrGraceExpired() {
        long now = System.currentTimeMillis() / 1000;
        Diamond.Reservation reservation = new Diamond.Reservation(
            BigInteger.valueOf(7),
            "0x2222222222222222222222222222222222222222",
            BigInteger.valueOf(25_000_000),
            "0x1111111111111111111111111111111111111111",
            BigInteger.valueOf(2),
            BigInteger.valueOf(now - 7_200),
            BigInteger.valueOf(now - 86_401),
            BigInteger.ZERO,
            BigInteger.ZERO,
            "0x3333333333333333333333333333333333333333",
            "0x3333333333333333333333333333333333333333",
            BigInteger.valueOf(20_000_000)
        );

        List<LabAdminCancellationOption> recordedOptions = ReflectionTestUtils.invokeMethod(
            service, "providerCancellationOptions", reservation, now, Boolean.TRUE
        );
        List<LabAdminCancellationOption> expiredOptions = ReflectionTestUtils.invokeMethod(
            service, "providerCancellationOptions", reservation, now, Boolean.FALSE
        );

        assertThat(recordedOptions).isEmpty();
        assertThat(expiredOptions).isEmpty();
    }

    @Test
    void pendingProviderOptionsExposeManualDenialPenalty() {
        long now = System.currentTimeMillis() / 1000;
        Diamond.Reservation reservation = new Diamond.Reservation(
            BigInteger.valueOf(7),
            "0x2222222222222222222222222222222222222222",
            BigInteger.valueOf(25_000_000),
            "0x1111111111111111111111111111111111111111",
            BigInteger.ZERO,
            BigInteger.valueOf(now + 3_600),
            BigInteger.valueOf(now + 7_200),
            BigInteger.valueOf(now),
            BigInteger.valueOf(300),
            "0x3333333333333333333333333333333333333333",
            "0x3333333333333333333333333333333333333333",
            BigInteger.ZERO
        );

        List<LabAdminCancellationOption> options = ReflectionTestUtils.invokeMethod(
            service, "providerCancellationOptions", reservation, now, Boolean.FALSE
        );

        assertThat(options).extracting(option -> option.reasonCode())
            .containsExactly(1, 2, 6, 7);
        assertThat(options).extracting(option -> option.reputationPenalty())
            .containsExactly(-1, 0, 0, 0);
    }

    @Test
    void confirmedReservationUsesProviderCancellationTransaction() throws Exception {
        String wallet = "0x1111111111111111111111111111111111111111";
        BigInteger labId = BigInteger.valueOf(7);
        String keyHex = "0x" + "cd".repeat(32);
        long now = System.currentTimeMillis() / 1000;
        Diamond.Reservation reservation = new Diamond.Reservation(
            labId,
            "0x2222222222222222222222222222222222222222",
            BigInteger.valueOf(25_000_000),
            wallet,
            BigInteger.ONE,
            BigInteger.valueOf(now + 3600),
            BigInteger.valueOf(now + 7200),
            BigInteger.ZERO,
            BigInteger.ZERO,
            wallet,
            wallet,
            BigInteger.valueOf(20_000_000)
        );
        Diamond readonly = mock(Diamond.class);
        Diamond writable = mock(Diamond.class);
        RemoteFunctionCall<Diamond.Reservation> reservationCall = mockRemoteFunctionCall();
        RemoteFunctionCall<Diamond.Lab> labCall = mockRemoteFunctionCall();
        RemoteFunctionCall<TransactionReceipt> transactionCall = mockRemoteFunctionCall();
        TransactionReceipt receipt = new TransactionReceipt();
        receipt.setStatus("0x1");
        receipt.setTransactionHash("0xtx");
        when(institutionalWalletService.isConfigured()).thenReturn(true);
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(wallet);
        when(walletService.isLabProvider(wallet)).thenReturn(true);
        when(walletService.isLabOwnedByProvider(wallet, labId)).thenReturn(true);
        when(readonly.getReservation(org.mockito.ArgumentMatchers.any(byte[].class))).thenReturn(reservationCall);
        when(reservationCall.send()).thenReturn(reservation);
        when(readonly.getLab(labId)).thenReturn(labCall);
        when(labCall.send()).thenReturn(new Diamond.Lab(labId, new Diamond.LabBase(
            "https://lab.example.edu/metadata.json",
            BigInteger.ONE,
            "https://lab.example.edu/guacamole",
            "guac:id:local",
            BigInteger.ZERO,
            BigInteger.ZERO
        )));
        when(writable.cancelConfirmedBookingByProvider(
            org.mockito.ArgumentMatchers.any(byte[].class), eq(BigInteger.valueOf(7))
        )).thenReturn(transactionCall);
        when(transactionCall.send()).thenReturn(receipt);
        doReturn(readonly).when(service).loadReadonlyDiamond();
        doReturn(writable).when(service).loadWritableDiamond(org.mockito.ArgumentMatchers.anyString());

        var response = service.cancelReservation(keyHex, 7, "cancel-command-1");

        assertThat(response.action()).isEqualTo("cancelConfirmedBookingByProvider");
        assertThat(response.transactionHash()).isEqualTo("0xtx");
        verify(writable).cancelConfirmedBookingByProvider(
            org.mockito.ArgumentMatchers.any(byte[].class), eq(BigInteger.valueOf(7))
        );
    }

    @Test
    void serviceFailureCanCancelAnAlreadyStartedAccessAuthorizedReservation() throws Exception {
        String wallet = "0x1111111111111111111111111111111111111111";
        BigInteger labId = BigInteger.valueOf(7);
        String keyHex = "0x" + "ef".repeat(32);
        long now = System.currentTimeMillis() / 1000;
        Diamond.Reservation reservation = new Diamond.Reservation(
            labId,
            "0x2222222222222222222222222222222222222222",
            BigInteger.valueOf(25_000_000),
            wallet,
            BigInteger.valueOf(2),
            BigInteger.valueOf(now - 600),
            BigInteger.valueOf(now + 3_000),
            BigInteger.ZERO,
            BigInteger.ZERO,
            wallet,
            wallet,
            BigInteger.valueOf(20_000_000)
        );
        Diamond readonly = mock(Diamond.class);
        Diamond writable = mock(Diamond.class);
        RemoteFunctionCall<Diamond.Reservation> reservationCall = mockRemoteFunctionCall();
        RemoteFunctionCall<Diamond.Lab> labCall = mockRemoteFunctionCall();
        RemoteFunctionCall<Boolean> sessionStartedCall = mockRemoteFunctionCall();
        RemoteFunctionCall<TransactionReceipt> transactionCall = mockRemoteFunctionCall();
        TransactionReceipt receipt = new TransactionReceipt();
        receipt.setStatus("0x1");
        receipt.setTransactionHash("0xservice-failure");
        when(institutionalWalletService.isConfigured()).thenReturn(true);
        when(institutionalWalletService.getInstitutionalWalletAddress()).thenReturn(wallet);
        when(walletService.isLabProvider(wallet)).thenReturn(true);
        when(walletService.isLabOwnedByProvider(wallet, labId)).thenReturn(true);
        when(readonly.getReservation(org.mockito.ArgumentMatchers.any(byte[].class))).thenReturn(reservationCall);
        when(reservationCall.send()).thenReturn(reservation);
        when(readonly.getLab(labId)).thenReturn(labCall);
        when(labCall.send()).thenReturn(new Diamond.Lab(labId, new Diamond.LabBase(
            "https://lab.example.edu/metadata.json",
            BigInteger.ONE,
            "https://lab.example.edu/guacamole",
            "guac:id:local",
            BigInteger.ZERO,
            BigInteger.ZERO
        )));
        when(readonly.hasReservationSessionStarted(org.mockito.ArgumentMatchers.any(byte[].class)))
            .thenReturn(sessionStartedCall);
        when(sessionStartedCall.send()).thenReturn(false);
        when(writable.cancelConfirmedBookingByProvider(
            org.mockito.ArgumentMatchers.any(byte[].class), eq(BigInteger.valueOf(8))
        )).thenReturn(transactionCall);
        when(transactionCall.send()).thenReturn(receipt);
        doReturn(readonly).when(service).loadReadonlyDiamond();
        doReturn(writable).when(service).loadWritableDiamond(org.mockito.ArgumentMatchers.anyString());

        var response = service.cancelReservation(keyHex, 8, "service-failure-command-1");

        assertThat(response.action()).isEqualTo("cancelConfirmedBookingByProvider");
        assertThat(response.transactionHash()).isEqualTo("0xservice-failure");
        verify(writable).cancelConfirmedBookingByProvider(
            org.mockito.ArgumentMatchers.any(byte[].class), eq(BigInteger.valueOf(8))
        );
    }

    @Test
    void pendingReservationsOnlyAllowProviderDenialReasons() {
        assertThat((boolean) ReflectionTestUtils.invokeMethod(
            service, "isPendingProviderReason", BigInteger.ONE
        )).isTrue();
        assertThat((boolean) ReflectionTestUtils.invokeMethod(
            service, "isPendingProviderReason", BigInteger.valueOf(7)
        )).isTrue();
        assertThat((boolean) ReflectionTestUtils.invokeMethod(
            service, "isPendingProviderReason", BigInteger.valueOf(3)
        )).isFalse();
    }

    @SuppressWarnings("unchecked")
    private static <T> RemoteFunctionCall<T> mockRemoteFunctionCall() {
        return (RemoteFunctionCall<T>) mock(RemoteFunctionCall.class);
    }
}
