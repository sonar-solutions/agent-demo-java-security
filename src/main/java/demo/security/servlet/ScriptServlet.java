package demo.security.servlet;

import demo.security.util.Utils;

import javax.script.ScriptException;
import javax.servlet.ServletException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.logging.Level;
import java.util.logging.Logger;

@WebServlet("/scripts")
public class ScriptServlet extends HttpServlet {

    private static final Logger LOGGER = Logger.getLogger(ScriptServlet.class.getName());
    private static final String ADMIN_ROLE = "admin";

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        if (request.getUserPrincipal() == null) {
            sendErrorSafely(response, HttpServletResponse.SC_UNAUTHORIZED);
            return;
        }
        if (!request.isUserInRole(ADMIN_ROLE)) {
            sendErrorSafely(response, HttpServletResponse.SC_FORBIDDEN);
            return;
        }

        String data = request.getParameter("data");
        try {
            Utils.executeJs(data);
        } catch (ScriptException e) {
            throw new RuntimeException(e);
        }
    }

    private static void sendErrorSafely(HttpServletResponse response, int status) {
        try {
            response.sendError(status);
        } catch (IOException e) {
            LOGGER.log(Level.WARNING, e, () -> "Failed to send error response with status " + status);
        }
    }
}