package decentralabs.blockchain.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

class BackendOperatingModeConfigurationTest {

    @Test
    void lazilyResolvesTheLegacyDefaultAndAnExplicitProviderMode() {
        BackendOperatingModeConfiguration defaults = new BackendOperatingModeConfiguration();
        assertThat(defaults.operatingMode()).isEqualTo(BackendOperatingMode.CONSUMER_ONLY);

        BackendOperatingModeConfiguration legacy = new BackendOperatingModeConfiguration();
        ReflectionTestUtils.setField(legacy, "legacyProvidersEnabled", true);
        assertThat(legacy.operatingMode()).isEqualTo(BackendOperatingMode.PROVIDER_CONSUMER);

        BackendOperatingModeConfiguration explicit = new BackendOperatingModeConfiguration();
        ReflectionTestUtils.setField(explicit, "configuredMode", " provider_consumer ");
        explicit.validate();
        assertThat(explicit.operatingMode()).isEqualTo(BackendOperatingMode.PROVIDER_CONSUMER);
    }

    @Test
    void rejectsUnsupportedExplicitBackendModesAtStartup() {
        BackendOperatingModeConfiguration configuration = new BackendOperatingModeConfiguration();
        ReflectionTestUtils.setField(configuration, "configuredMode", "provider");

        assertThatThrownBy(configuration::validate)
            .isInstanceOf(IllegalArgumentException.class)
            .hasMessageContaining("Unsupported blockchain.services.mode");
    }
}
