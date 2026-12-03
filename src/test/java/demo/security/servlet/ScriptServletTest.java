package demo.security.servlet;

import org.junit.Test;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.security.Principal;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class ScriptServletTest {

    @Test
    public void doPost_unauthenticated_returns401AndNeverReadsData() throws Exception {
        ScriptServlet servlet = new ScriptServlet();
        HttpServletRequest request = mock(HttpServletRequest.class);
        HttpServletResponse response = mock(HttpServletResponse.class);

        when(request.getUserPrincipal()).thenReturn(null);

        servlet.doPost(request, response);

        verify(response).sendError(HttpServletResponse.SC_UNAUTHORIZED);
        verify(request, never()).getParameter("data");
    }

    @Test
    public void doPost_authenticatedNonAdmin_returns403AndNeverReadsData() throws Exception {
        ScriptServlet servlet = new ScriptServlet();
        HttpServletRequest request = mock(HttpServletRequest.class);
        HttpServletResponse response = mock(HttpServletResponse.class);
        Principal principal = mock(Principal.class);

        when(request.getUserPrincipal()).thenReturn(principal);
        when(request.isUserInRole("admin")).thenReturn(false);

        servlet.doPost(request, response);

        verify(response).sendError(HttpServletResponse.SC_FORBIDDEN);
        verify(request, never()).getParameter("data");
    }
}
