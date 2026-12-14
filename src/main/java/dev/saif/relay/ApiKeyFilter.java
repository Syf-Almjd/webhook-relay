package dev.saif.relay;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/** Every request needs the API key and a small body. */
@Component
class ApiKeyFilter extends OncePerRequestFilter {
  private static final int MAX_BODY_BYTES = 64 * 1024;

  private final byte[] expected;

  ApiKeyFilter(RelayProperties properties) {
    expected = ("Bearer " + properties.apiKey()).getBytes(StandardCharsets.UTF_8);
  }

  /** Health probes carry no key; everything else, metrics included, needs it. */
  @Override
  protected boolean shouldNotFilter(HttpServletRequest request) {
    return request.getRequestURI().startsWith("/actuator/health");
  }

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    String header = request.getHeader("Authorization");
    byte[] given = header == null ? new byte[0] : header.getBytes(StandardCharsets.UTF_8);
    if (!MessageDigest.isEqual(expected, given)) {
      response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
      return;
    }
    // Rotate and retry are POSTs without a body.
    String path = request.getRequestURI();
    boolean hasBody =
        request.getMethod().equals("POST")
            && !path.endsWith("/rotate")
            && !path.endsWith("/retry");
    // A body must declare its length, so that the limit cannot be skipped by chunking.
    if (hasBody
        && (request.getContentLengthLong() < 0
            || request.getContentLengthLong() > MAX_BODY_BYTES)) {
      response.setStatus(HttpServletResponse.SC_REQUEST_ENTITY_TOO_LARGE);
      return;
    }
    chain.doFilter(request, response);
  }
}
