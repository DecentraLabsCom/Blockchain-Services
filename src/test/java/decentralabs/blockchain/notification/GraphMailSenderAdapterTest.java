package decentralabs.blockchain.notification;

import static org.junit.jupiter.api.Assertions.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.when;

import com.azure.core.credential.AccessToken;
import com.azure.core.credential.TokenRequestContext;
import com.azure.identity.ClientSecretCredential;
import com.azure.identity.ClientSecretCredentialBuilder;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import okhttp3.Call;
import okhttp3.OkHttpClient;
import okhttp3.Protocol;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.ResponseBody;
import okio.Buffer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.MockedConstruction;
import org.mockito.junit.jupiter.MockitoExtension;
import reactor.core.publisher.Mono;

/**
 * Tests for GraphMailSenderAdapter.
 * Note: Tests that call send() are limited because actual Azure token acquisition 
 * requires valid Azure AD credentials. These tests focus on configuration validation.
 */
@ExtendWith(MockitoExtension.class)
@DisplayName("GraphMailSenderAdapter Tests")
class GraphMailSenderAdapterTest {

    @Mock
    private OkHttpClient httpClient;

    private ObjectMapper objectMapper;
    private NotificationProperties.Mail mailProps;

    @BeforeEach
    void setUp() {
        objectMapper = new ObjectMapper();
        mailProps = new NotificationProperties.Mail();
        mailProps.setEnabled(true);
        mailProps.setFrom("noreply@test.com");
        mailProps.setFromName("Test Sender");
        
        NotificationProperties.Graph graph = new NotificationProperties.Graph();
        graph.setTenantId("test-tenant-id");
        graph.setClientId("test-client-id");
        graph.setClientSecret("test-client-secret");
        graph.setFrom("graph-sender@test.com");
        mailProps.setGraph(graph);
        
        // Also set up SMTP to avoid NPEs
        NotificationProperties.Smtp smtp = new NotificationProperties.Smtp();
        smtp.setHost("smtp.test.com");
        smtp.setPort(587);
        mailProps.setSmtp(smtp);
    }

    private NotificationMessage createSimpleMessage(List<String> recipients, String subject, String textBody) {
        return new NotificationMessage(recipients, subject, textBody, null, null, null);
    }

    @Nested
    @DisplayName("Configuration Validation Tests")
    class ConfigurationValidationTests {

        @Test
        @DisplayName("Should throw when tenant ID is null")
        void shouldThrowWhenTenantIdNull() {
            mailProps.getGraph().setTenantId(null);
            
            // Creating adapter will fail because Azure ClientSecretCredentialBuilder 
            // requires tenantId
            assertThrows(Exception.class, () -> 
                new GraphMailSenderAdapter(mailProps, httpClient, objectMapper)
            );
        }

        @Test
        @DisplayName("Should throw when tenant ID is blank")
        void shouldThrowWhenTenantIdBlank() {
            mailProps.getGraph().setTenantId("   ");
            
            assertThrows(Exception.class, () ->
                new GraphMailSenderAdapter(mailProps, httpClient, objectMapper)
            );
        }

        @Test
        @DisplayName("Should throw when client ID is null")
        void shouldThrowWhenClientIdNull() {
            mailProps.getGraph().setClientId(null);
            
            assertThrows(Exception.class, () ->
                new GraphMailSenderAdapter(mailProps, httpClient, objectMapper)
            );
        }

        @Test
        @DisplayName("Should throw when client secret is null")
        void shouldThrowWhenClientSecretNull() {
            mailProps.getGraph().setClientSecret(null);
            
            assertThrows(Exception.class, () ->
                new GraphMailSenderAdapter(mailProps, httpClient, objectMapper)
            );
        }
    }

    @Nested
    @DisplayName("Recipient Validation Tests")
    class RecipientValidationTests {

        @Test
        @DisplayName("Should skip send when recipients is null - graceful handling")
        void shouldSkipWhenRecipientsNull() {
            GraphMailSenderAdapter adapter = new GraphMailSenderAdapter(mailProps, httpClient, objectMapper);
            
            NotificationMessage message = createSimpleMessage(null, "Test", "Body");
            
            assertThat(adapter.send(message).status()).isEqualTo(MailSendResult.Status.SKIPPED);
        }

        @Test
        @DisplayName("Should skip send when recipients is empty - graceful handling")
        void shouldSkipWhenRecipientsEmpty() {
            GraphMailSenderAdapter adapter = new GraphMailSenderAdapter(mailProps, httpClient, objectMapper);
            
            NotificationMessage message = createSimpleMessage(List.of(), "Test", "Body");
            
            assertThat(adapter.send(message).status()).isEqualTo(MailSendResult.Status.SKIPPED);
        }
    }

    @Test
    @DisplayName("Should submit escaped Graph sender address with filtered recipients and an ICS attachment")
    void sendsHtmlMessageAndCalendarAttachmentThroughGraph() throws Exception {
        ClientSecretCredential credential = mock(ClientSecretCredential.class);
        when(credential.getToken(any(TokenRequestContext.class))).thenReturn(Mono.just(
            new AccessToken("access-token", OffsetDateTime.now(ZoneOffset.UTC).plusHours(1))
        ));
        Call call = mock(Call.class);
        AtomicReference<Request> captured = new AtomicReference<>();
        when(httpClient.newCall(any(Request.class))).thenAnswer(invocation -> {
            captured.set(invocation.getArgument(0));
            return call;
        });
        when(call.execute()).thenAnswer(invocation -> new Response.Builder()
            .request(captured.get()).protocol(Protocol.HTTP_1_1).code(202).message("Accepted")
            .body(ResponseBody.create("", null)).build());

        try (MockedConstruction<ClientSecretCredentialBuilder> ignored = mockCredentialBuilder(credential)) {
            mailProps.getGraph().setFrom("notifications+lab@example.com");
            GraphMailSenderAdapter adapter = new GraphMailSenderAdapter(mailProps, httpClient, objectMapper);
            NotificationMessage message = new NotificationMessage(
                Arrays.asList(" user@example.com ", null, " ", "second@example.com"),
                "Reservation confirmed", "plain text", "<p>confirmed</p>", "BEGIN:VCALENDAR\nEND:VCALENDAR", null
            );

            assertThat(adapter.send(message).status()).isEqualTo(MailSendResult.Status.SENT);
            Request request = captured.get();
            assertThat(request.url().encodedPath()).isEqualTo("/v1.0/users/notifications%2Blab%40example.com/sendMail");
            assertThat(request.header("Authorization")).isEqualTo("Bearer access-token");
            Buffer body = new Buffer();
            request.body().writeTo(body);
            var json = objectMapper.readTree(body.readUtf8());
            assertThat(json.path("saveToSentItems").asBoolean()).isFalse();
            assertThat(json.at("/message/body/content").asText()).isEqualTo("<p>confirmed</p>");
            assertThat(json.at("/message/toRecipients")).hasSize(2);
            assertThat(json.at("/message/attachments/0/name").asText()).isEqualTo("reservation.ics");
        }
    }

    @Test
    @DisplayName("Should report Graph HTTP errors and expired credentials without claiming a send")
    void reportsGraphSubmissionAndAuthenticationFailures() throws Exception {
        ClientSecretCredential credential = mock(ClientSecretCredential.class);
        Call call = mock(Call.class);
        AtomicReference<Request> captured = new AtomicReference<>();
        when(httpClient.newCall(any(Request.class))).thenAnswer(invocation -> {
            captured.set(invocation.getArgument(0));
            return call;
        });
        try (MockedConstruction<ClientSecretCredentialBuilder> ignored = mockCredentialBuilder(credential)) {
            GraphMailSenderAdapter adapter = new GraphMailSenderAdapter(mailProps, httpClient, objectMapper);
            NotificationMessage message = createSimpleMessage(List.of("user@example.com"), "Test", "Body");
            when(credential.getToken(any(TokenRequestContext.class))).thenReturn(Mono.just(
                new AccessToken("expired", OffsetDateTime.now(ZoneOffset.UTC).minusMinutes(1))
            ));
            assertThat(adapter.send(message)).isEqualTo(MailSendResult.failed("Graph authentication failed"));
            org.mockito.Mockito.verifyNoInteractions(httpClient);

            when(credential.getToken(any(TokenRequestContext.class))).thenReturn(Mono.just(
                new AccessToken("access-token", OffsetDateTime.now(ZoneOffset.UTC).plusHours(1))
            ));
            when(call.execute()).thenAnswer(invocation -> new Response.Builder()
                .request(captured.get()).protocol(Protocol.HTTP_1_1).code(503).message("Unavailable")
                .body(ResponseBody.create("", null)).build());
            assertThat(adapter.send(message)).isEqualTo(MailSendResult.failed("Graph mail submission failed"));
        }
    }

    @Test
    void incompleteConfigurationSkipsDeliveryAndTransportExceptionsAreReported() throws Exception {
        mailProps.getGraph().setFrom(null);
        mailProps.setFrom(" ");
        GraphMailSenderAdapter unconfigured = new GraphMailSenderAdapter(mailProps, httpClient, objectMapper);
        assertThat(unconfigured.send(createSimpleMessage(List.of("user@example.com"), "Test", "Body")).status())
            .isEqualTo(MailSendResult.Status.SKIPPED);

        mailProps.setFrom("sender@example.com");
        ClientSecretCredential credential = mock(ClientSecretCredential.class);
        when(credential.getToken(any(TokenRequestContext.class))).thenReturn(Mono.just(
            new AccessToken("access-token", OffsetDateTime.now(ZoneOffset.UTC).plusHours(1))
        ));
        Call call = mock(Call.class);
        when(httpClient.newCall(any(Request.class))).thenReturn(call);
        when(call.execute()).thenThrow(new java.io.IOException("connection reset"));
        try (MockedConstruction<ClientSecretCredentialBuilder> ignored = mockCredentialBuilder(credential)) {
            GraphMailSenderAdapter adapter = new GraphMailSenderAdapter(mailProps, httpClient, objectMapper);
            assertThat(adapter.send(createSimpleMessage(List.of("user@example.com"), "Test", "Body")))
                .isEqualTo(MailSendResult.failed("Graph delivery failed"));
        }
    }

    private MockedConstruction<ClientSecretCredentialBuilder> mockCredentialBuilder(
        ClientSecretCredential credential
    ) {
        return mockConstruction(ClientSecretCredentialBuilder.class, (builder, context) -> {
            when(builder.tenantId(anyString())).thenReturn(builder);
            when(builder.clientId(anyString())).thenReturn(builder);
            when(builder.clientSecret(anyString())).thenReturn(builder);
            when(builder.build()).thenReturn(credential);
        });
    }

    @Nested
    @DisplayName("From Address Resolution Tests")
    class FromAddressResolutionTests {

        @Test
        @DisplayName("Should use graph from address when set")
        void shouldUseGraphFromAddress() {
            mailProps.getGraph().setFrom("graph@test.com");
            mailProps.setFrom("default@test.com");
            
            GraphMailSenderAdapter adapter = new GraphMailSenderAdapter(mailProps, httpClient, objectMapper);
            
            // Adapter is created successfully with graph from address
            assertNotNull(adapter);
        }

        @Test
        @DisplayName("Should fall back to default from when graph from is null")
        void shouldFallbackToDefaultFrom() {
            mailProps.getGraph().setFrom(null);
            mailProps.setFrom("default@test.com");
            
            GraphMailSenderAdapter adapter = new GraphMailSenderAdapter(mailProps, httpClient, objectMapper);
            
            assertNotNull(adapter);
        }

        @Test
        @DisplayName("Should fall back to default from when graph from is blank")
        void shouldFallbackToDefaultFromWhenBlank() {
            mailProps.getGraph().setFrom("   ");
            mailProps.setFrom("default@test.com");
            
            GraphMailSenderAdapter adapter = new GraphMailSenderAdapter(mailProps, httpClient, objectMapper);
            
            assertNotNull(adapter);
        }
    }

    @Nested
    @DisplayName("OkHttpClient Initialization Tests")
    class HttpClientTests {

        @Test
        @DisplayName("Should use provided OkHttpClient")
        void shouldUseProvidedHttpClient() {
            GraphMailSenderAdapter adapter = new GraphMailSenderAdapter(mailProps, httpClient, objectMapper);
            assertNotNull(adapter);
        }

        @Test
        @DisplayName("Should create default OkHttpClient when null provided")
        void shouldCreateDefaultHttpClient() {
            GraphMailSenderAdapter adapter = new GraphMailSenderAdapter(mailProps, null, objectMapper);
            assertNotNull(adapter);
        }
    }

    @Nested
    @DisplayName("Constructor Tests")
    class ConstructorTests {

        @Test
        @DisplayName("Should create adapter with valid configuration")
        void shouldCreateAdapterWithValidConfiguration() {
            GraphMailSenderAdapter adapter = new GraphMailSenderAdapter(mailProps, httpClient, objectMapper);
            assertNotNull(adapter);
        }

        @Test
        @DisplayName("Should accept null ObjectMapper")
        void shouldAcceptNullObjectMapper() {
            // The adapter uses objectMapper to serialize, passing null may cause NPE later
            // but constructor should not fail
            GraphMailSenderAdapter adapter = new GraphMailSenderAdapter(mailProps, httpClient, null);
            assertNotNull(adapter);
        }
    }
}
