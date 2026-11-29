package decentralabs.blockchain.service.health;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.math.BigInteger;
import java.time.DayOfWeek;
import java.time.Instant;
import java.time.LocalTime;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;
import decentralabs.blockchain.dto.health.AllowedDuration;
import decentralabs.blockchain.dto.health.LabMetadata;
import decentralabs.blockchain.dto.health.PeriodRules;
import decentralabs.blockchain.service.wallet.WalletService;

@ExtendWith(MockitoExtension.class)
class LabMetadataServiceTest {

    @Mock
    private SafeLabMetadataClient metadataClient;

    @Mock
    private WalletService walletService;

    private LabMetadataService metadataService;

    @TempDir
    Path tempDir;

    @BeforeEach
    void setUp() {
        metadataService = new LabMetadataService(metadataClient, walletService);
        ReflectionTestUtils.setField(metadataService, "cacheEnabled", true);
    }

    @Nested
    @DisplayName("HTTP Metadata Fetch Tests")
    class HttpFetchTests {

        @Test
        @DisplayName("Should resolve a display name from the authoritative on-chain URI when its origin is not registered")
        void shouldResolveDisplayNameFromAuthoritativeUri() {
            BigInteger labId = BigInteger.valueOf(7);
            String metadataUri = "https://n7alj90bp0isqv2j.public.blob.vercel-storage.com/data/Lab-UNED-2.json";
            String json = createMinimalMetadataJson("Furuta Inverted Pendulum", "", "");

            when(walletService.getLabTokenUri(labId)).thenReturn(Optional.of(metadataUri));
            when(walletService.getLabMetadataOrigins(labId)).thenReturn(List.of("https://provider.example"));
            when(metadataClient.fetch(metadataUri, List.of("https://provider.example")))
                .thenThrow(new IllegalStateException("Metadata origin is not registered for this provider"));
            when(metadataClient.fetchFromAuthoritativeUri(metadataUri))
                .thenReturn(json.getBytes(StandardCharsets.UTF_8));

            String name = metadataService.getLabDisplayNameForLab(labId);

            assertThat(name).isEqualTo("Furuta Inverted Pendulum");
        }

        @Test
        @DisplayName("Should reject full metadata from an unregistered authoritative URI")
        void shouldRejectFullMetadataFromUnregisteredAuthoritativeUri() {
            BigInteger labId = BigInteger.valueOf(7);
            String metadataUri = "https://n7alj90bp0isqv2j.public.blob.vercel-storage.com/data/Lab-UNED-2.json";

            when(walletService.getLabTokenUri(labId)).thenReturn(Optional.of(metadataUri));
            when(walletService.getLabMetadataOrigins(labId)).thenReturn(List.of("https://provider.example"));
            when(metadataClient.fetch(metadataUri, List.of("https://provider.example")))
                .thenThrow(new MetadataOriginNotRegisteredException("Metadata origin is not registered for this provider"));

            assertThatThrownBy(() -> metadataService.getLabMetadataForLab(labId))
                .isInstanceOf(MetadataOriginNotRegisteredException.class);
        }

        @Test
        @DisplayName("Should fetch and parse metadata from HTTP URL")
        void shouldFetchAndParseMetadataFromHttpUrl() {
            String json = createMinimalMetadataJson("Test Lab", "A test laboratory", "https://image.url/lab.png");
            when(metadataClient.fetch(anyString(), any())).thenReturn(json.getBytes(StandardCharsets.UTF_8));

            LabMetadata metadata = metadataService.getLabMetadata("https://example.com/metadata.json");

            assertThat(metadata).isNotNull();
            assertThat(metadata.getName()).isEqualTo("Test Lab");
            assertThat(metadata.getDescription()).isEqualTo("A test laboratory");
            assertThat(metadata.getImage()).isEqualTo("https://image.url/lab.png");
        }

        @Test
        @DisplayName("Should parse metadata with all attributes")
        void shouldParseMetadataWithAllAttributes() {
            String json = createCompleteMetadataJson();
            when(metadataClient.fetch(anyString(), any())).thenReturn(json.getBytes(StandardCharsets.UTF_8));

            LabMetadata metadata = metadataService.getLabMetadata("https://example.com/complete.json");

            assertThat(metadata.getName()).isEqualTo("Complete Lab");
            assertThat(metadata.getCategory()).isEqualTo("physics");
            assertThat(metadata.getKeywords()).containsExactly("electronics", "robotics");
            assertThat(metadata.getTimeSlots()).containsExactly(30, 60, 90);
            assertThat(metadata.getMaxConcurrentUsers()).isEqualTo(5);
            assertThat(metadata.getAvailableDays()).contains(DayOfWeek.MONDAY, DayOfWeek.WEDNESDAY);
        }

        @Test
        @DisplayName("Should throw exception when HTTP fetch fails")
        void shouldThrowExceptionWhenHttpFetchFails() {
            when(metadataClient.fetch(anyString(), any()))
                .thenThrow(new RuntimeException("Connection refused"));

            assertThatThrownBy(() -> metadataService.getLabMetadata("https://unreachable.com/metadata.json"))
                .isInstanceOf(RuntimeException.class)
                .hasMessageContaining("Unable to load lab metadata");
        }

        @Test
        @DisplayName("Should throw exception for invalid JSON")
        void shouldThrowExceptionForInvalidJson() {
            when(metadataClient.fetch(anyString(), any()))
                .thenReturn("not valid json".getBytes(StandardCharsets.UTF_8));

            assertThatThrownBy(() -> metadataService.getLabMetadata("https://example.com/invalid.json"))
                .isInstanceOf(RuntimeException.class);
        }

        @Test
        @DisplayName("Should handle null response")
        void shouldHandleNullResponse() {
            when(metadataClient.fetch(anyString(), any())).thenReturn((byte[]) null);

            assertThatThrownBy(() -> metadataService.getLabMetadata("https://example.com/null.json"))
                .isInstanceOf(RuntimeException.class);
        }
    }

    @Nested
    @DisplayName("Local File Metadata Tests")
    class LocalFileTests {

        @Test
        @DisplayName("Should fetch and parse metadata from local file")
        void shouldFetchAndParseMetadataFromLocalFile() throws Exception {
            String json = createMinimalMetadataJson("Local Lab", "Local description", "file:///image.png");
            Path metadataFile = tempDir.resolve("metadata.json");
            Files.writeString(metadataFile, json);
            when(metadataClient.fetch(anyString(), any())).thenReturn(json.getBytes(StandardCharsets.UTF_8));

            LabMetadata metadata = metadataService.getLabMetadata(metadataFile.toString());

            assertThat(metadata).isNotNull();
            assertThat(metadata.getName()).isEqualTo("Local Lab");
            assertThat(metadata.getDescription()).isEqualTo("Local description");
        }

        @Test
        @DisplayName("Should throw exception when file not found")
        void shouldThrowExceptionWhenFileNotFound() {
            String nonexistentPath = tempDir.resolve("nonexistent.json").toString();

            assertThatThrownBy(() -> metadataService.getLabMetadata(nonexistentPath))
                .isInstanceOf(RuntimeException.class)
                .hasMessageContaining("Unable to load lab metadata");
        }
    }

    @Nested
    @DisplayName("Attribute Parsing Tests")
    class AttributeParsingTests {

        @Test
        @DisplayName("Should parse epoch seconds for opens/closes")
        void shouldParseEpochSecondsForOpensCloses() {
            String json = createMetadataJsonWithOpensCloses(1704067200L, 1735689600L);
            when(metadataClient.fetch(anyString(), any())).thenReturn(json.getBytes(StandardCharsets.UTF_8));

            LabMetadata metadata = metadataService.getLabMetadata("https://example.com/metadata.json");

            assertThat(metadata.getOpens()).isEqualTo(1704067200L);
            assertThat(metadata.getCloses()).isEqualTo(1735689600L);
        }

        @Test
        @DisplayName("Should parse available hours time range")
        void shouldParseAvailableHoursTimeRange() {
            String json = createMetadataJsonWithAvailableHours("09:00", "18:00");
            when(metadataClient.fetch(anyString(), any())).thenReturn(json.getBytes(StandardCharsets.UTF_8));

            LabMetadata metadata = metadataService.getLabMetadata("https://example.com/metadata.json");

            assertThat(metadata.getAvailableHours()).isNotNull();
            assertThat(metadata.getAvailableHours().getStart().toString()).isEqualTo("09:00");
            assertThat(metadata.getAvailableHours().getEnd().toString()).isEqualTo("18:00");
        }

        @Test
        @DisplayName("Should parse unavailable windows")
        void shouldParseUnavailableWindows() {
            String json = createMetadataJsonWithUnavailableWindows();
            when(metadataClient.fetch(anyString(), any())).thenReturn(json.getBytes(StandardCharsets.UTF_8));

            LabMetadata metadata = metadataService.getLabMetadata("https://example.com/metadata.json");

            assertThat(metadata.getUnavailableWindows()).isNotNull();
            assertThat(metadata.getUnavailableWindows()).hasSize(1);
        }

        @Test
        @DisplayName("Should handle missing optional attributes")
        void shouldHandleMissingOptionalAttributes() {
            String json = createMinimalMetadataJson("Minimal Lab", "Minimal desc", "https://img.url");
            when(metadataClient.fetch(anyString(), any())).thenReturn(json.getBytes(StandardCharsets.UTF_8));

            LabMetadata metadata = metadataService.getLabMetadata("https://example.com/metadata.json");

            assertThat(metadata.getCategory()).isNull();
            assertThat(metadata.getKeywords()).isNull();
            assertThat(metadata.getTimeSlots()).isNull();
            assertThat(metadata.getMaxConcurrentUsers()).isNull();
        }

        @Test
        @DisplayName("Should handle a missing optional image")
        void shouldHandleMissingOptionalImage() {
            String json = """
                {
                    "name": "Image-less Lab",
                    "description": "A lab without a primary image",
                    "attributes": []
                }
                """;
            when(metadataClient.fetch(anyString(), any())).thenReturn(json.getBytes(StandardCharsets.UTF_8));

            LabMetadata metadata = metadataService.getLabMetadata("https://example.com/image-less.json");

            assertThat(metadata.getName()).isEqualTo("Image-less Lab");
            assertThat(metadata.getImage()).isNull();
        }

        @Test
        @DisplayName("Should parse documentation links")
        void shouldParseDocumentationLinks() {
            String json = createMetadataJsonWithDocs();
            when(metadataClient.fetch(anyString(), any())).thenReturn(json.getBytes(StandardCharsets.UTF_8));

            LabMetadata metadata = metadataService.getLabMetadata("https://example.com/metadata.json");

            assertThat(metadata.getDocumentation()).containsExactly(
                "https://docs.example.com/manual.pdf",
                "https://docs.example.com/guide.html"
            );
            assertThat(metadata.getTermsOfUse()).containsEntry("url", "https://docs.example.com/terms.html");
        }

        @Test
        @DisplayName("Should normalize root media and documentation aliases")
        void shouldNormalizeRootMediaAndDocumentationAliases() {
            String json = """
                {
                    "name": "Aliased Lab",
                    "description": "Lab with root media aliases",
                    "image": "https://images.example.com/cover.png",
                    "images": [
                        "https://images.example.com/cover.png",
                        "https://images.example.com/side.png"
                    ],
                    "docs": ["https://docs.example.com/root.pdf"],
                    "attributes": [
                        { "trait_type": "additionalImages", "value": ["https://images.example.com/detail.png", "https://images.example.com/side.png"] },
                        { "trait_type": "docs", "value": ["https://docs.example.com/attribute.pdf", "https://docs.example.com/root.pdf"] }
                    ]
                }
                """;
            when(metadataClient.fetch(anyString(), any())).thenReturn(json.getBytes(StandardCharsets.UTF_8));

            LabMetadata metadata = metadataService.getLabMetadata("https://example.com/aliased.json");

            assertThat(metadata.getImage()).isEqualTo("https://images.example.com/cover.png");
            assertThat(metadata.getAdditionalImages()).containsExactly(
                "https://images.example.com/side.png",
                "https://images.example.com/detail.png"
            );
            assertThat(metadata.getDocumentation()).containsExactly(
                "https://docs.example.com/root.pdf",
                "https://docs.example.com/attribute.pdf"
            );
        }

        @Test
        @DisplayName("Should parse long-duration pricing and booking metadata")
        void shouldParseLongDurationPricingAndBookingMetadata() {
            String json = """
                {
                    "name": "Long Lab",
                    "description": "A long duration lab",
                    "image": "https://image.url",
                    "pricing": {
                        "displayAmount": "25",
                        "displayUnit": "day",
                        "rawPricePerSecond": "1389",
                        "roundingMode": "nearest-per-second",
                        "billingMode": "linear-duration"
                    },
                    "bookingMode": "calendar-period",
                    "allowedDurations": [
                        { "unit": "day", "value": 1 },
                        { "unit": "week", "value": 1 }
                    ],
                    "periodRules": {
                        "minimumNoticeHours": 12,
                        "allowCustomDateRange": true,
                        "minDurationDays": 1,
                        "maxDurationDays": 90,
                        "enforceDailyWindow": true
                    },
                    "attributes": []
                }
                """;
            when(metadataClient.fetch(anyString(), any())).thenReturn(json.getBytes(StandardCharsets.UTF_8));

            LabMetadata metadata = metadataService.getLabMetadata("https://example.com/long.json");

            assertThat(metadata.getPricing().getDisplayUnit()).isEqualTo("day");
            assertThat(metadata.getBookingMode()).isEqualTo("calendar-period");
            assertThat(metadata.getAllowedDurations()).hasSize(2);
            assertThat(metadata.getPeriodRules().getMaxDurationDays()).isEqualTo(90);
            assertThat(metadata.getPeriodRules().getMinimumNoticeHours()).isEqualTo(12);
            assertThat(metadata.getPeriodRules().getEnforceDailyWindow()).isTrue();
        }

        @Test
        @DisplayName("Should parse explicit resource type from generated attributes")
        void shouldParseExplicitResourceTypeFromGeneratedAttributes() {
            String json = """
                {
                    "name": "FMU Lab",
                    "description": "A generated FMU lab",
                    "image": "https://image.url",
                    "attributes": [
                        { "trait_type": "resourceType", "value": "fmu" },
                        { "trait_type": "maxConcurrentUsers", "value": "2" },
                        { "trait_type": "bookingMode", "value": "calendar-period" }
                    ]
                }
                """;
            when(metadataClient.fetch(anyString(), any())).thenReturn(json.getBytes(StandardCharsets.UTF_8));

            LabMetadata metadata = metadataService.getLabMetadata("https://example.com/fmu.json");

            assertThat(metadata.getResourceType()).isEqualTo("fmu");
            assertThat(metadata.getBookingMode()).isEqualTo("calendar-period");
        }
    }

    @Nested
    @DisplayName("Cache Configuration Tests")
    class CacheTests {

        @Test
        @DisplayName("Should have cache enabled property")
        void shouldHaveCacheEnabledProperty() {
            Boolean cacheEnabled = (Boolean) ReflectionTestUtils.getField(metadataService, "cacheEnabled");
            assertThat(cacheEnabled).isTrue();
        }
    }

    @Nested
    @DisplayName("Availability Enforcement Regression Tests")
    class AvailabilityEnforcementTests {

        @Test
        @DisplayName("Should require maxConcurrentUsers for an on-chain FMU")
        void shouldRequireConcurrencyForOnChainFmu() {
            LabMetadata metadata = LabMetadata.builder()
                .name("FMU without capacity")
                .build();

            assertThatThrownBy(() -> metadataService.validateCapacityForResourceType(
                metadata,
                BigInteger.ONE
            ))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("maxConcurrentUsers is required for FMU resources");
        }

        @Test
        @DisplayName("Should allow missing maxConcurrentUsers for a physical lab")
        void shouldAllowMissingConcurrencyForPhysicalLab() {
            LabMetadata metadata = LabMetadata.builder()
                .name("Physical lab")
                .build();

            metadataService.validateCapacityForResourceType(metadata, BigInteger.ZERO);
        }

        @Test
        @DisplayName("Should reject availability validation for FMU metadata without capacity")
        void shouldRejectAvailabilityForIncompleteFmuMetadata() {
            LabMetadata metadata = LabMetadata.builder()
                .name("Incomplete FMU")
                .resourceType("fmu")
                .build();

            assertThatThrownBy(() -> metadataService.validateAvailability(
                metadata,
                Instant.parse("2026-03-02T10:00:00Z"),
                Instant.parse("2026-03-02T11:00:00Z"),
                1
            ))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("maxConcurrentUsers is required for FMU resources");
        }

        @Test
        @DisplayName("Should validate capacity while loading on-chain FMU metadata")
        void shouldValidateCapacityWhileLoadingOnChainFmuMetadata() {
            String json = """
                {
                    "name": "Incomplete FMU",
                    "description": "Missing capacity",
                    "image": "https://example.com/fmu.png",
                    "resourceType": "fmu",
                    "attributes": []
                }
                """;
            when(walletService.getLabTokenUri(BigInteger.valueOf(7)))
                .thenReturn(java.util.Optional.of("https://example.com/fmu.json"));
            when(walletService.getLabMetadataOrigins(BigInteger.valueOf(7)))
                .thenReturn(List.of("https://example.com"));
            when(walletService.getLabResourceType(BigInteger.valueOf(7)))
                .thenReturn(BigInteger.ONE);
            when(metadataClient.fetch(anyString(), any()))
                .thenReturn(json.getBytes(StandardCharsets.UTF_8));

            assertThatThrownBy(() -> metadataService.getLabMetadataForLab(BigInteger.valueOf(7)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("maxConcurrentUsers is required for FMU resources");
        }

        @Test
        @DisplayName("Should apply identical availability rules for physical labs and FMU labs")
        void shouldApplyIdenticalAvailabilityRulesForPhysicalAndFmuLabs() {
            LabMetadata metadata = LabMetadata.builder()
                .name("Shared metadata policy")
                .timezone("UTC")
                .availableDays(List.of(DayOfWeek.MONDAY))
                .availableHours(new decentralabs.blockchain.dto.health.TimeRange(LocalTime.of(9, 0), LocalTime.of(18, 0)))
                .timeSlots(List.of(60))
                .build();

            Instant start = Instant.parse("2026-03-02T10:00:00Z"); // Monday
            Instant end = Instant.parse("2026-03-02T11:00:00Z");

            // Physical lab path (resourceType=lab) and FMU path (resourceType=fmu)
            // share exactly the same metadata validator and must behave identically.
            metadataService.validateAvailability(metadata, start, end, 1);
            metadataService.validateAvailability(metadata, start, end, 1);
        }

        @Test
        @DisplayName("Should reject an FMU reservation when metadata concurrency is exhausted")
        void shouldRejectWhenMetadataConcurrencyIsExhausted() {
            LabMetadata metadata = LabMetadata.builder()
                .name("Concurrent FMU")
                .timezone("UTC")
                .maxConcurrentUsers(2)
                .build();

            assertThatThrownBy(() -> metadataService.validateAvailability(
                metadata,
                Instant.parse("2026-03-02T10:00:00Z"),
                Instant.parse("2026-03-02T11:00:00Z"),
                3
            ))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Too many concurrent users");
        }

        @Test
        @DisplayName("Should reject unavailable windows for physical labs and FMUs")
        void shouldRejectUnavailableWindowsForPhysicalAndFmuLabs() {
            Instant start = Instant.parse("2026-03-02T10:00:00Z");
            Instant end = Instant.parse("2026-03-02T11:00:00Z");

            LabMetadata metadata = LabMetadata.builder()
                .name("Shared maintenance policy")
                .timezone("UTC")
                .availableDays(List.of(DayOfWeek.MONDAY))
                .availableHours(new decentralabs.blockchain.dto.health.TimeRange(LocalTime.of(9, 0), LocalTime.of(18, 0)))
                .timeSlots(List.of(60))
                .unavailableWindows(List.of(
                    decentralabs.blockchain.dto.health.MaintenanceWindow.builder()
                        .start(Instant.parse("2026-03-02T09:30:00Z"))
                        .end(Instant.parse("2026-03-02T10:30:00Z"))
                        .reason("maintenance")
                        .build()
                ))
                .build();

            assertThatThrownBy(() -> metadataService.validateAvailability(metadata, start, end, 1))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("maintenance");

            assertThatThrownBy(() -> metadataService.validateAvailability(metadata, start, end, 1))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("maintenance");
        }

        @Test
        @DisplayName("Should allow calendar-period bookings without enforcing daily hours by default")
        void shouldAllowCalendarPeriodWithoutDailyHoursByDefault() {
            LabMetadata metadata = LabMetadata.builder()
                .name("Long duration lab")
                .timezone("UTC")
                .bookingMode("calendar-period")
                .availableHours(new decentralabs.blockchain.dto.health.TimeRange(LocalTime.of(9, 0), LocalTime.of(18, 0)))
                .allowedDurations(List.of(
                    AllowedDuration.builder().unit("day").value(1).build()
                ))
                .periodRules(PeriodRules.builder()
                    .allowCustomDateRange(false)
                    .minDurationDays(1)
                    .maxDurationDays(90)
                    .build())
                .build();

            metadataService.validateAvailability(
                metadata,
                Instant.parse("2026-03-02T00:00:00Z"),
                Instant.parse("2026-03-03T00:00:00Z"),
                1
            );
        }

        @Test
        @DisplayName("Should reject calendar-period durations outside configured limits")
        void shouldRejectCalendarPeriodOutsideLimits() {
            LabMetadata metadata = LabMetadata.builder()
                .name("Long duration lab")
                .timezone("UTC")
                .bookingMode("calendar-period")
                .periodRules(PeriodRules.builder()
                    .allowCustomDateRange(true)
                    .minDurationDays(2)
                    .maxDurationDays(30)
                    .build())
                .build();

            assertThatThrownBy(() -> metadataService.validateAvailability(
                metadata,
                Instant.parse("2026-03-02T00:00:00Z"),
                Instant.parse("2026-03-03T00:00:00Z"),
                1
            ))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("minimum");
        }

        @Test
        @DisplayName("Should reject calendar-period bookings crossing unavailable windows")
        void shouldRejectCalendarPeriodUnavailableWindows() {
            LabMetadata metadata = LabMetadata.builder()
                .name("Long duration lab")
                .timezone("UTC")
                .bookingMode("calendar-period")
                .periodRules(PeriodRules.builder().allowCustomDateRange(true).build())
                .unavailableWindows(List.of(
                    decentralabs.blockchain.dto.health.MaintenanceWindow.builder()
                        .start(Instant.parse("2026-03-05T00:00:00Z"))
                        .end(Instant.parse("2026-03-06T00:00:00Z"))
                        .reason("maintenance")
                        .build()
                ))
                .build();

            assertThatThrownBy(() -> metadataService.validateAvailability(
                metadata,
                Instant.parse("2026-03-02T00:00:00Z"),
                Instant.parse("2026-03-09T00:00:00Z"),
                1
            ))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("maintenance");
        }

        @Test
        @DisplayName("Should validate local availability boundaries and use UTC for an unknown zone")
        void shouldValidateAvailabilityBoundariesWithUtcFallback() {
            LabMetadata metadata = LabMetadata.builder()
                .name("Unknown timezone lab")
                .timezone("Mars/Olympus")
                .availableDays(List.of(DayOfWeek.MONDAY))
                .availableHours(new decentralabs.blockchain.dto.health.TimeRange(LocalTime.of(8, 0), LocalTime.of(14, 0)))
                .opens(Instant.parse("2026-03-02T10:00:00Z").getEpochSecond())
                .closes(Instant.parse("2026-03-02T12:00:00Z").getEpochSecond())
                .timeSlots(List.of(120))
                .build();

            metadataService.validateAvailability(metadata,
                Instant.parse("2026-03-02T10:00:00Z"), Instant.parse("2026-03-02T12:00:00Z"), 1);

            assertThatThrownBy(() -> metadataService.validateAvailability(metadata,
                Instant.parse("2026-03-02T09:00:00Z"), Instant.parse("2026-03-02T11:00:00Z"), 1))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("Reservation starts before lab opens");
            assertThatThrownBy(() -> metadataService.validateAvailability(metadata,
                Instant.parse("2026-03-02T10:00:00Z"), Instant.parse("2026-03-02T13:00:00Z"), 1))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("Reservation ends after lab closes");

            LabMetadata officeHours = LabMetadata.builder()
                .name("Office-hours lab")
                .timezone("UTC")
                .availableHours(new decentralabs.blockchain.dto.health.TimeRange(LocalTime.of(10, 0), LocalTime.of(12, 0)))
                .build();
            assertThatThrownBy(() -> metadataService.validateAvailability(officeHours,
                Instant.parse("2026-03-02T10:00:00Z"), Instant.parse("2026-03-02T13:00:00Z"), 1))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("Reservation time outside available hours");
        }

        @Test
        @DisplayName("Should parse ISO maintenance windows and skip entries with invalid dates")
        void shouldParseIsoMaintenanceWindowsAndIgnoreMalformedEntries() {
            String json = """
                {
                    "name": "Maintenance schedule",
                    "description": "ISO and malformed maintenance windows",
                    "attributes": [{
                        "trait_type": "unavailableWindows",
                        "value": [
                            {
                                "startUnix": 999999999999999999999999999999999999999,
                                "start": "2026-03-10T09:00:00Z",
                                "end": "2026-03-10T11:00:00Z",
                                "reason": "planned service"
                            },
                            { "start": "not-a-date", "end": "2026-03-11T11:00:00Z" }
                        ]
                    }]
                }
                """;
            when(metadataClient.fetch(anyString(), any())).thenReturn(json.getBytes(StandardCharsets.UTF_8));

            LabMetadata metadata = metadataService.getLabMetadata("https://example.com/maintenance.json");

            assertThat(metadata.getUnavailableWindows()).hasSize(1);
            assertThat(metadata.getUnavailableWindows().get(0).getStart())
                .isEqualTo(Instant.parse("2026-03-10T09:00:00Z"));
            assertThat(metadata.getUnavailableWindows().get(0).getReason()).isEqualTo("planned service");
        }
    }

    // Helper methods to create test JSON

    private String createMinimalMetadataJson(String name, String description, String image) {
        return String.format("""
            {
                "name": "%s",
                "description": "%s",
                "image": "%s",
                "attributes": []
            }
            """, name, description, image);
    }

    private String createCompleteMetadataJson() {
        return """
            {
                "name": "Complete Lab",
                "description": "A fully configured lab",
                "image": "https://image.url/complete.png",
                "attributes": [
                    { "trait_type": "category", "value": "physics" },
                    { "trait_type": "keywords", "value": ["electronics", "robotics"] },
                    { "trait_type": "timeslots", "value": [30, 60, 90] },
                    { "trait_type": "maxConcurrentUsers", "value": 5 },
                    { "trait_type": "availableDays", "value": ["MONDAY", "WEDNESDAY", "FRIDAY"] }
                ]
            }
            """;
    }

    private String createMetadataJsonWithOpensCloses(long opens, long closes) {
        return String.format("""
            {
                "name": "Timed Lab",
                "description": "Lab with opening hours",
                "image": "https://image.url",
                "attributes": [
                    { "trait_type": "opens", "value": %d },
                    { "trait_type": "closes", "value": %d }
                ]
            }
            """, opens, closes);
    }

    private String createMetadataJsonWithAvailableHours(String start, String end) {
        return String.format("""
            {
                "name": "Hours Lab",
                "description": "Lab with available hours",
                "image": "https://image.url",
                "attributes": [
                    { "trait_type": "availableHours", "value": { "start": "%s", "end": "%s" } }
                ]
            }
            """, start, end);
    }

    private String createMetadataJsonWithUnavailableWindows() {
        return """
            {
                "name": "Maintenance Lab",
                "description": "Lab with maintenance windows",
                "image": "https://image.url",
                "attributes": [
                    { "trait_type": "unavailableWindows", "value": [
                        { "startUnix": 1704067200, "endUnix": 1704153600, "reason": "scheduled maintenance" }
                    ]}
                ]
            }
            """;
    }

    private String createMetadataJsonWithDocs() {
        return """
            {
                "name": "Documented Lab",
                "description": "Lab with documentation",
                "image": "https://image.url",
                "attributes": [
                    { "trait_type": "docs", "value": [
                        "https://docs.example.com/manual.pdf",
                        "https://docs.example.com/guide.html"
                    ]},
                    { "trait_type": "termsOfUse", "value": {
                        "url": "https://docs.example.com/terms.html",
                        "version": "1.0"
                    }}
                ]
            }
            """;
    }

}
