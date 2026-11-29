package decentralabs.blockchain.controller.labadmin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import decentralabs.blockchain.service.labadmin.LabAdminService;
import java.io.FileNotFoundException;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.servlet.HandlerMapping;

class LabContentControllerTest {

    private final LabAdminService labAdminService = mock(LabAdminService.class);
    private final LabContentController controller = new LabContentController(labAdminService);

    @Test
    void servesPublicContentWithItsSafeHeadersAndCachePolicy() throws Exception {
        Resource resource = new ByteArrayResource("guide".getBytes());
        when(labAdminService.loadContentResource("docs/guide.html")).thenReturn(resource);
        when(labAdminService.contentTypeFor("docs/guide.html")).thenReturn("text/html");
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/lab-content/docs/guide.html");
        request.setAttribute(HandlerMapping.PATH_WITHIN_HANDLER_MAPPING_ATTRIBUTE, "/lab-content/docs/guide.html");

        var response = controller.content(request);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(response.getBody()).isSameAs(resource);
        assertThat(response.getHeaders().getFirst("Access-Control-Allow-Origin")).isEqualTo("*");
        assertThat(response.getHeaders().getFirst("Access-Control-Allow-Methods")).isEqualTo("GET, HEAD, OPTIONS");
        assertThat(response.getHeaders().getFirst("X-Content-Type-Options")).isEqualTo("nosniff");
        assertThat(response.getHeaders().getCacheControl()).contains("max-age=3600").contains("public");
    }

    @Test
    void derivesTheContentPathFromTheRequestUriWhenThereIsNoMappingAttribute() throws Exception {
        when(labAdminService.loadContentResource("assets/model.glb"))
            .thenReturn(new ByteArrayResource(new byte[] {1, 2, 3}));
        when(labAdminService.contentTypeFor("assets/model.glb")).thenReturn("model/gltf-binary");
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/lab-content/assets/model.glb");

        assertThat(controller.content(request).getStatusCode()).isEqualTo(HttpStatus.OK);

        verify(labAdminService).loadContentResource("assets/model.glb");
    }

    @Test
    void returnsNotFoundForRetiredOrMissingContent() throws Exception {
        when(labAdminService.loadContentResource("old/asset.png"))
            .thenThrow(new FileNotFoundException("asset was removed"));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/lab-content/old/asset.png");
        request.setAttribute(HandlerMapping.PATH_WITHIN_HANDLER_MAPPING_ATTRIBUTE, "/lab-content/old/asset.png");

        assertThat(controller.content(request).getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
    }

    @Test
    void returnsBadRequestForInvalidContentPathsOrMediaTypes() throws Exception {
        when(labAdminService.loadContentResource("")).thenReturn(new ByteArrayResource(new byte[] {1}));
        when(labAdminService.contentTypeFor("")).thenThrow(new IllegalArgumentException("unsupported path"));
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/outside-prefix");
        request.setAttribute(HandlerMapping.PATH_WITHIN_HANDLER_MAPPING_ATTRIBUTE, "/outside-prefix");

        assertThat(controller.content(request).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        verify(labAdminService).loadContentResource("");
    }
}
