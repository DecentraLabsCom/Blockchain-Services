package decentralabs.blockchain.controller.labadmin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import decentralabs.blockchain.dto.labadmin.LabAdminAssetResponse;
import decentralabs.blockchain.dto.labadmin.LabAdminPublishRequest;
import decentralabs.blockchain.dto.labadmin.LabAdminReservationCancelRequest;
import decentralabs.blockchain.dto.labadmin.LabAdminTransactionResponse;
import decentralabs.blockchain.exception.IdempotencyKeyPayloadMismatchException;
import decentralabs.blockchain.service.auth.JwtService;
import decentralabs.blockchain.service.labadmin.LabAdminService;
import java.io.IOException;
import java.math.BigInteger;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.web.multipart.MultipartFile;

@ExtendWith(MockitoExtension.class)
class LabAdminControllerTest {
    @Mock
    private LabAdminService labAdminService;

    @Mock
    private JwtService jwtService;

    private LabAdminController controller;

    private final LabAdminTransactionResponse transaction = new LabAdminTransactionResponse(
        true, "update", "0xtx", "0x1", BigInteger.valueOf(7), null
    );

    @BeforeEach
    void setUp() {
        controller = new LabAdminController(labAdminService, jwtService);
    }

    @Test
    void reservationListsUseDefaultPaginatedAndCursorServicePaths() throws Exception {
        when(labAdminService.listLabs()).thenReturn(Map.of("labs", 2));
        when(labAdminService.listUpcomingReservations("gw")).thenReturn(Map.of("items", 1));
        when(labAdminService.listUpcomingReservations("gw", 5, 20)).thenReturn(Map.of("offset", 5));
        when(labAdminService.listActionableReservations("gw")).thenReturn(Map.of("items", 2));
        when(labAdminService.listActionableReservations("gw", 5, 20)).thenReturn(Map.of("offset", 5));
        when(labAdminService.listActionableReservations("gw", 0, 20, "next")).thenReturn(Map.of("cursor", "next"));
        when(labAdminService.guacamoleConnections()).thenReturn(Map.of("connections", 3));

        assertThat(controller.labs().getStatusCode().value()).isEqualTo(200);
        assertThat(controller.upcomingReservations(null, null, "gw").getBody()).isEqualTo(Map.of("items", 1));
        assertThat(controller.upcomingReservations(5, 20, "gw").getBody()).isEqualTo(Map.of("offset", 5));
        assertThat(controller.actionableReservations(null, null, null, "gw").getBody()).isEqualTo(Map.of("items", 2));
        assertThat(controller.actionableReservations(5, 20, null, "gw").getBody()).isEqualTo(Map.of("offset", 5));
        assertThat(controller.actionableReservations(null, 20, "next", "gw").getBody()).isEqualTo(Map.of("cursor", "next"));
        assertThat(controller.guacamoleConnections().getBody()).isEqualTo(Map.of("connections", 3));
        verify(labAdminService).listActionableReservations("gw", 0, 20, "next");
    }

    @Test
    void listEndpointsTranslateValidationFailuresAndUnexpectedServiceErrors() throws Exception {
        when(labAdminService.listLabs()).thenThrow(new IllegalArgumentException("invalid gateway"));
        assertThat(controller.labs().getStatusCode().value()).isEqualTo(400);

        when(labAdminService.listUpcomingReservations("gw")).thenThrow(new IllegalStateException("scope denied"));
        assertThat(controller.upcomingReservations(null, null, "gw").getStatusCode().value()).isEqualTo(400);

        when(labAdminService.listUpcomingReservations("rpc")).thenThrow(new IOException("node offline"));
        ResponseEntity<?> failedUpcoming = controller.upcomingReservations(null, null, "rpc");
        assertThat(failedUpcoming.getStatusCode().value()).isEqualTo(500);
        assertThat(failedUpcoming.getBody()).asString().contains("Failed to list upcoming reservations");

        when(labAdminService.listActionableReservations("bad")).thenThrow(new IllegalArgumentException("bad cursor"));
        assertThat(controller.actionableReservations(null, null, null, "bad").getStatusCode().value()).isEqualTo(400);
    }

    @Test
    void cancellationForwardsOptionalBodyAndMapsValidationFailure() throws Exception {
        when(labAdminService.cancelReservation("0xkey", 7, "cmd-1", "gw")).thenReturn(transaction);
        assertThat(controller.cancelReservation("0xkey", new LabAdminReservationCancelRequest(7), "cmd-1", "gw").getBody())
            .isEqualTo(transaction);
        assertThat(controller.cancelReservation("0xkey", null, null, null).getStatusCode().value()).isEqualTo(200);
        verify(labAdminService).cancelReservation("0xkey", null, null, null);

        when(labAdminService.cancelReservation("bad", 0, null, null))
            .thenThrow(new IllegalArgumentException("invalid cancellation reason"));
        assertThat(controller.cancelReservation("bad", new LabAdminReservationCancelRequest(0), null, null)
            .getStatusCode().value()).isEqualTo(400);
    }

    @Test
    void assetEndpointsReturnServiceResultsAndReportClientAndStorageErrors() throws Exception {
        MultipartFile file = new MockMultipartFile("file", "image.png", "image/png", new byte[] {1, 2, 3});
        LabAdminAssetResponse saved = new LabAdminAssetResponse(true, "lab-7", "images/image.png",
            "https://lab.example/images/image.png", "image/png", 3);
        when(labAdminService.saveAsset("lab-7", "images", file)).thenReturn(saved);
        assertThat(controller.uploadAsset("lab-7", "images", file).getBody()).isEqualTo(saved);

        org.mockito.Mockito.doThrow(new IllegalArgumentException("unsupported image"))
            .when(labAdminService).saveAsset("lab-7", "images", file);
        assertThat(controller.uploadAsset("lab-7", "images", file).getStatusCode().value()).isEqualTo(400);
        org.mockito.Mockito.doThrow(new IOException("disk full"))
            .when(labAdminService).saveAsset("lab-7", "images", file);
        assertThat(controller.uploadAsset("lab-7", "images", file).getStatusCode().value()).isEqualTo(500);

        when(labAdminService.deleteAsset("images/image.png")).thenReturn(null);
        assertThat(controller.deleteAsset(Map.of("path", "images/image.png")).getStatusCode().value()).isEqualTo(200);
        assertThat(controller.deleteAsset(null).getStatusCode().value()).isEqualTo(200);
        org.mockito.Mockito.doThrow(new IllegalArgumentException("invalid asset path"))
            .when(labAdminService).deleteAsset("../../secret");
        assertThat(controller.deleteAsset(Map.of("path", "../../secret")).getStatusCode().value()).isEqualTo(400);
        verify(labAdminService).deleteAsset(null);
    }

    @Test
    void publishUpdateAndDeleteForwardIdempotencyKeysAndMapConflicts() throws Exception {
        LabAdminPublishRequest request = new LabAdminPublishRequest(
            "full", true, null, Map.of("name", "Lab"), BigInteger.ONE,
            "https://lab.example/guac", "guac:id", 0, false, null
        );
        when(labAdminService.publish(request)).thenReturn(transaction);
        when(labAdminService.publish(request, "publish-1")).thenReturn(transaction);
        when(labAdminService.update(BigInteger.valueOf(7), request)).thenReturn(transaction);
        when(labAdminService.update(BigInteger.valueOf(7), request, "update-1")).thenReturn(transaction);
        when(labAdminService.deleteLab(BigInteger.valueOf(7))).thenReturn(transaction);
        when(labAdminService.deleteLab(BigInteger.valueOf(7), "delete-1")).thenReturn(transaction);
        assertThat(controller.publish(request, " ").getStatusCode().value()).isEqualTo(200);
        assertThat(controller.publish(request, "publish-1").getBody()).isEqualTo(transaction);
        assertThat(controller.update(BigInteger.valueOf(7), request, null).getStatusCode().value()).isEqualTo(200);
        assertThat(controller.update(BigInteger.valueOf(7), request, "update-1").getBody()).isEqualTo(transaction);
        assertThat(controller.deleteLab(BigInteger.valueOf(7), "").getStatusCode().value()).isEqualTo(200);
        assertThat(controller.deleteLab(BigInteger.valueOf(7), "delete-1").getBody()).isEqualTo(transaction);

        when(labAdminService.publish(request, "conflict"))
            .thenThrow(new IdempotencyKeyPayloadMismatchException());
        assertThat(controller.publish(request, "conflict").getStatusCode().value()).isEqualTo(409);
        when(labAdminService.update(BigInteger.valueOf(7), request, "conflict"))
            .thenThrow(new IdempotencyKeyPayloadMismatchException());
        assertThat(controller.update(BigInteger.valueOf(7), request, "conflict").getStatusCode().value()).isEqualTo(409);
    }

    @Test
    void listingActionsAndFmuDescribeTokenValidateInputs() throws Exception {
        when(labAdminService.listLab(BigInteger.valueOf(7), true)).thenReturn(transaction);
        when(labAdminService.listLab(BigInteger.valueOf(7), false, "unlist-1")).thenReturn(transaction);
        assertThat(controller.listLab(BigInteger.valueOf(7), null).getBody()).isEqualTo(transaction);
        assertThat(controller.unlistLab(BigInteger.valueOf(7), "unlist-1").getBody()).isEqualTo(transaction);

        assertThat(controller.fmuProviderDescribeToken(null).getStatusCode().value()).isEqualTo(400);
        assertThat(controller.fmuProviderDescribeToken(Map.of("fmuFileName", "model.zip")).getStatusCode().value())
            .isEqualTo(400);
        when(jwtService.generateToken(any(), eq(null))).thenReturn("signed-token");
        ResponseEntity<?> tokenResponse = controller.fmuProviderDescribeToken(Map.of("fmuFileName", "  Model.FMU  "));
        assertThat(tokenResponse.getStatusCode().value()).isEqualTo(200);
        assertThat(tokenResponse.getBody()).asString().contains("signed-token");
        ArgumentCaptor<Map<String, Object>> claims = ArgumentCaptor.captor();
        verify(jwtService).generateToken(claims.capture(), eq(null));
        assertThat(claims.getValue()).containsEntry("accessKey", "Model.FMU").containsEntry("resourceType", "fmu");
    }
}
