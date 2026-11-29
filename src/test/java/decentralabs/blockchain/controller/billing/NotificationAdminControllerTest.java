package decentralabs.blockchain.controller.billing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.Collections;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import com.fasterxml.jackson.databind.ObjectMapper;

import decentralabs.blockchain.security.AdminNetworkAccessPolicy;
import decentralabs.blockchain.security.LabAdminGatewayScope;
import decentralabs.blockchain.notification.MailDriver;
import decentralabs.blockchain.notification.MailSendResult;
import decentralabs.blockchain.notification.MailSenderAdapter;
import decentralabs.blockchain.notification.MailSenderFactory;
import decentralabs.blockchain.notification.NotificationMessage;
import decentralabs.blockchain.notification.NotificationConfigService;
import decentralabs.blockchain.notification.NotificationProperties;
import decentralabs.blockchain.notification.NotificationUpdateRequest;

/**
 * Unit tests for NotificationAdminController.
 * Tests notification configuration and testing endpoints.
 */
@ExtendWith(MockitoExtension.class)
class NotificationAdminControllerTest {

    @Mock
    private NotificationConfigService notificationConfigService;

    @Mock
    private MailSenderFactory mailSenderFactory;

    @Mock
    private AdminNetworkAccessPolicy adminNetworkAccessPolicy;

    @InjectMocks
    private NotificationAdminController notificationAdminController;

    private MockMvc mockMvc;
    private ObjectMapper objectMapper;

    @BeforeEach
    void setUp() {
        lenient().when(adminNetworkAccessPolicy.isRequestAllowed(any(), any())).thenReturn(true);
        mockMvc = createMockMvc();
        objectMapper = new ObjectMapper();
    }

    private MockMvc createMockMvc() {
        HandlerInterceptor gatewayScope = new HandlerInterceptor() {
            @Override
            public boolean preHandle(
                HttpServletRequest request,
                HttpServletResponse response,
                Object handler
            ) {
                if (request.getAttribute(LabAdminGatewayScope.REQUEST_ATTRIBUTE) == null) {
                    request.setAttribute(
                        LabAdminGatewayScope.REQUEST_ATTRIBUTE,
                        LabAdminGatewayScope.forGateway("gateway.example")
                    );
                }
                return true;
            }
        };
        return MockMvcBuilders.standaloneSetup(notificationAdminController)
            .addInterceptors(gatewayScope)
            .build();
    }

    @Nested
    @DisplayName("Get Config Endpoint Tests")
    class GetConfigTests {

        @Test
        @DisplayName("Should get notification config successfully")
        void shouldGetConfigSuccessfully() throws Exception {
            Map<String, Object> publicConfig = Map.of(
                "enabled", true,
                "driver", "smtp",
                "from", "noreply@example.com"
            );

            when(notificationConfigService.getPublicConfig("gateway.example")).thenReturn(publicConfig);

            mockMvc.perform(get("/lab-admin/notifications"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.config.enabled").value(true));
        }
    }

    @Nested
    @DisplayName("Update Config Endpoint Tests")
    class UpdateConfigTests {

        @Test
        @DisplayName("Should update notification config successfully")
        void shouldUpdateConfigSuccessfully() throws Exception {
            NotificationUpdateRequest request = new NotificationUpdateRequest(
                true,
                MailDriver.SMTP,
                "noreply@example.com",
                "Lab Gateway",
                List.of("admin@example.com"),
                "UTC",
                new NotificationUpdateRequest.Smtp(
                    "smtp.example.com",
                    587,
                    "user",
                    "pass",
                    true,
                    true,
                    5000
                ),
                null
            );

            NotificationProperties.Mail mailConfig = new NotificationProperties.Mail();
            mailConfig.setEnabled(true);
            mailConfig.getSmtp().setPassword("must-not-leave-the-server");
            Map<String, Object> publicConfig = Map.of(
                "enabled", true,
                "smtp", Map.of("passwordConfigured", true)
            );

            when(notificationConfigService.validateUpdate(any(String.class), any())).thenReturn(Collections.emptyList());
            when(notificationConfigService.updateMailConfig(any(String.class), any())).thenReturn(mailConfig);
            when(notificationConfigService.getPublicConfig("gateway.example")).thenReturn(publicConfig);

            mockMvc.perform(put("/lab-admin/notifications")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.config.smtp.passwordConfigured").value(true))
                .andExpect(jsonPath("$.config.smtp.password").doesNotExist());
        }

        @Test
        @DisplayName("Should reject invalid config update")
        void shouldRejectInvalidConfigUpdate() throws Exception {
            NotificationUpdateRequest request = new NotificationUpdateRequest(
                true,
                MailDriver.SMTP,
                null, // Missing from address
                null,
                Collections.emptyList(),
                null,
                null,
                null
            );

            when(notificationConfigService.validateUpdate(any(String.class), any()))
                .thenReturn(List.of("From address is required", "SMTP configuration is required"));

            mockMvc.perform(put("/lab-admin/notifications")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.error").exists());
        }

        @Test
        @DisplayName("Should handle error during config update")
        void shouldHandleErrorDuringUpdate() throws Exception {
            NotificationUpdateRequest request = new NotificationUpdateRequest(
                true, MailDriver.SMTP, "from@example.com", "Test",
                List.of("to@example.com"), "UTC", null, null
            );

            when(notificationConfigService.validateUpdate(any(String.class), any())).thenReturn(Collections.emptyList());
            when(notificationConfigService.updateMailConfig(any(String.class), any()))
                .thenThrow(new RuntimeException("Database error"));

            mockMvc.perform(put("/lab-admin/notifications")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.error").value("Failed to update notification config"));
        }
    }

    @Nested
    @DisplayName("Test Notification Endpoint Tests")
    class TestNotificationTests {

        @Test
        @DisplayName("Should send test notification successfully")
        void shouldSendTestSuccessfully() throws Exception {
            NotificationProperties.Mail mailConfig = new NotificationProperties.Mail();
            mailConfig.setDefaultTo(List.of("admin@example.com"));

            when(notificationConfigService.getMailConfig("gateway.example")).thenReturn(mailConfig);
            when(notificationConfigService.validateMailConfig("gateway.example")).thenReturn(Collections.emptyList());
            
            MailSenderAdapter mockSender = org.mockito.Mockito.mock(MailSenderAdapter.class);
            when(mailSenderFactory.resolve(any(NotificationProperties.Mail.class))).thenReturn(mockSender);
            when(mockSender.send(any())).thenReturn(MailSendResult.sent());

            mockMvc.perform(post("/lab-admin/notifications/test"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true));
        }

        @Test
        @DisplayName("Should return an error when the mail sender reports a delivery failure")
        void shouldReturnErrorWhenSenderReportsDeliveryFailure() throws Exception {
            NotificationProperties.Mail mailConfig = new NotificationProperties.Mail();
            mailConfig.setDefaultTo(List.of("admin@example.com"));

            when(notificationConfigService.getMailConfig("gateway.example")).thenReturn(mailConfig);
            when(notificationConfigService.validateMailConfig("gateway.example")).thenReturn(Collections.emptyList());

            MailSenderAdapter mockSender = org.mockito.Mockito.mock(MailSenderAdapter.class);
            when(mailSenderFactory.resolve(any(NotificationProperties.Mail.class))).thenReturn(mockSender);
            when(mockSender.send(any())).thenReturn(MailSendResult.failed("SMTP delivery failed"));

            mockMvc.perform(post("/lab-admin/notifications/test"))
                .andExpect(status().isBadGateway())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.error").value("SMTP delivery failed"));
        }

        @Test
        @DisplayName("Should not report success when the selected driver skips delivery")
        void shouldReturnErrorWhenSenderSkipsDelivery() throws Exception {
            NotificationProperties.Mail mailConfig = new NotificationProperties.Mail();
            mailConfig.setDefaultTo(List.of("admin@example.com"));

            when(notificationConfigService.getMailConfig("gateway.example")).thenReturn(mailConfig);
            when(notificationConfigService.validateMailConfig("gateway.example")).thenReturn(Collections.emptyList());

            MailSenderAdapter mockSender = org.mockito.Mockito.mock(MailSenderAdapter.class);
            when(mailSenderFactory.resolve(any(NotificationProperties.Mail.class))).thenReturn(mockSender);
            when(mockSender.send(any())).thenReturn(MailSendResult.skipped("Notification driver is disabled"));

            mockMvc.perform(post("/lab-admin/notifications/test"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.error").value("Notification driver is disabled"));
        }

        @Test
        @DisplayName("Should reject test when mail config invalid")
        void shouldRejectTestWhenConfigInvalid() throws Exception {
            NotificationProperties.Mail mailConfig = new NotificationProperties.Mail();

            when(notificationConfigService.getMailConfig("gateway.example")).thenReturn(mailConfig);
            when(notificationConfigService.validateMailConfig("gateway.example"))
                .thenReturn(List.of("SMTP host is required"));

            mockMvc.perform(post("/lab-admin/notifications/test"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.error").exists());
        }

        @Test
        @DisplayName("Should reject test when no recipients configured")
        void shouldRejectTestWhenNoRecipients() throws Exception {
            NotificationProperties.Mail mailConfig = new NotificationProperties.Mail();
            mailConfig.setDefaultTo(Collections.emptyList());

            when(notificationConfigService.getMailConfig("gateway.example")).thenReturn(mailConfig);
            when(notificationConfigService.validateMailConfig("gateway.example")).thenReturn(Collections.emptyList());

            mockMvc.perform(post("/lab-admin/notifications/test"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.error").value("No recipients configured (defaultTo is empty)"));
        }

        @Test
        @DisplayName("Should handle error during send")
        void shouldHandleErrorDuringSend() throws Exception {
            NotificationProperties.Mail mailConfig = new NotificationProperties.Mail();
            mailConfig.setDefaultTo(List.of("admin@example.com"));

            when(notificationConfigService.getMailConfig("gateway.example")).thenReturn(mailConfig);
            when(notificationConfigService.validateMailConfig("gateway.example")).thenReturn(Collections.emptyList());
            when(mailSenderFactory.resolve(any(NotificationProperties.Mail.class))).thenThrow(new RuntimeException("SMTP connection failed"));

            mockMvc.perform(post("/lab-admin/notifications/test"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.success").value(false));
        }
    }

    @Test
    void sendNotificationUsesGatewayDefaultsWhenTheCallerOmitsRecipients() {
        NotificationProperties.Mail mail = new NotificationProperties.Mail();
        mail.setEnabled(true);
        mail.setDefaultTo(List.of("lab-manager@example.com"));
        when(notificationConfigService.getMailConfig("gateway.example")).thenReturn(mail);
        when(notificationConfigService.validateMailConfig("gateway.example")).thenReturn(Collections.emptyList());
        MailSenderAdapter sender = mock(MailSenderAdapter.class);
        when(mailSenderFactory.resolve(mail)).thenReturn(sender);
        when(sender.send(any())).thenReturn(MailSendResult.sent());

        ResponseEntity<?> response = notificationAdminController.sendNotification(
            new NotificationMessage(List.of(), "Reservation", "Ready", "<p>Ready</p>", null, null),
            new MockHttpServletRequest(),
            LabAdminGatewayScope.forGateway("gateway.example")
        );

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        org.mockito.ArgumentCaptor<NotificationMessage> message =
            org.mockito.ArgumentCaptor.forClass(NotificationMessage.class);
        verify(sender).send(message.capture());
        assertThat(message.getValue().recipients()).containsExactly("lab-manager@example.com");
        assertThat(message.getValue().subject()).isEqualTo("Reservation");
    }

    @Test
    void sendNotificationRejectsDisabledMailAndMissingRecipientsWithoutSending() {
        NotificationProperties.Mail disabled = new NotificationProperties.Mail();
        disabled.setEnabled(false);
        when(notificationConfigService.getMailConfig("gateway.example")).thenReturn(disabled);
        ResponseEntity<?> disabledResponse = notificationAdminController.sendNotification(
            new NotificationMessage(List.of("student@example.com"), "Test", "Body", null, null, null),
            new MockHttpServletRequest(),
            LabAdminGatewayScope.forGateway("gateway.example")
        );
        assertThat(disabledResponse.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);

        NotificationProperties.Mail noRecipients = new NotificationProperties.Mail();
        noRecipients.setEnabled(true);
        noRecipients.setDefaultTo(Collections.emptyList());
        when(notificationConfigService.getMailConfig("gateway.example")).thenReturn(noRecipients);
        ResponseEntity<?> recipientResponse = notificationAdminController.sendNotification(
            new NotificationMessage(null, "Test", "Body", null, null, null),
            new MockHttpServletRequest(),
            LabAdminGatewayScope.forGateway("gateway.example")
        );

        assertThat(recipientResponse.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        org.mockito.Mockito.verifyNoInteractions(mailSenderFactory);
    }

    @Test
    void sendNotificationRejectsInvalidMailConfigurationBeforeResolvingASender() {
        NotificationProperties.Mail mail = new NotificationProperties.Mail();
        mail.setEnabled(true);
        when(notificationConfigService.getMailConfig("gateway.example")).thenReturn(mail);
        when(notificationConfigService.validateMailConfig("gateway.example"))
            .thenReturn(List.of("SMTP host is required"));

        ResponseEntity<?> response = notificationAdminController.sendNotification(
            new NotificationMessage(List.of("student@example.com"), "Test", "Body", null, null, null),
            new MockHttpServletRequest(),
            LabAdminGatewayScope.forGateway("gateway.example")
        );

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        org.mockito.Mockito.verifyNoInteractions(mailSenderFactory);
    }

    @Test
    void sendNotificationDoesNotExposeUnexpectedTransportErrors() {
        NotificationProperties.Mail mail = new NotificationProperties.Mail();
        mail.setEnabled(true);
        when(notificationConfigService.getMailConfig("gateway.example")).thenReturn(mail);
        when(notificationConfigService.validateMailConfig("gateway.example")).thenReturn(Collections.emptyList());
        when(mailSenderFactory.resolve(mail)).thenThrow(new IllegalStateException("private SMTP endpoint"));

        ResponseEntity<?> response = notificationAdminController.sendNotification(
            new NotificationMessage(List.of("student@example.com"), "Test", "Body", null, null, null),
            new MockHttpServletRequest(),
            LabAdminGatewayScope.forGateway("gateway.example")
        );

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR);
        assertThat(response.getBody().toString()).doesNotContain("private SMTP endpoint");
    }

    @Nested
    @DisplayName("Access Control Tests")
    class AccessControlTests {

        @BeforeEach
        void setUpAccess() {
            mockMvc = createMockMvc();
        }

        @Test
        @DisplayName("Should reject private network without access token")
        void shouldRejectPrivateNetworkWithoutToken() throws Exception {
            when(adminNetworkAccessPolicy.isRequestAllowed(any(), any())).thenReturn(false);
            mockMvc.perform(get("/lab-admin/notifications")
                    .with(req -> { req.setRemoteAddr("10.0.0.5"); return req; }))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.success").value(false));
        }

        @Test
        @DisplayName("Should reject institution-wide scope for Gateway settings")
        void shouldRejectInstitutionWideScope() throws Exception {
            mockMvc.perform(get("/lab-admin/notifications")
                    .requestAttr(
                        LabAdminGatewayScope.REQUEST_ATTRIBUTE,
                        LabAdminGatewayScope.forInstitution()
                    )
                    .with(req -> { req.setRemoteAddr("10.0.0.5"); return req; }))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.success").value(false));
        }
    }
}
