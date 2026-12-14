package dev.saif.relay;

import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import org.apache.hc.client5.http.DnsResolver;
import org.springframework.stereotype.Component;

/**
 * Stops the service being used to reach internal systems (SSRF). It is the HTTP client's DNS
 * resolver, so the address that is checked is the address that is connected to, and a name that
 * changes between registration and delivery (DNS rebinding) gains nothing.
 */
@Component
class NetworkPolicy implements DnsResolver {
  private final boolean allowPrivate;

  NetworkPolicy(RelayProperties properties) {
    allowPrivate = properties.allowPrivateTargets();
  }

  /** The reason a URL may not be registered, or null. */
  String refusal(String url) {
    URI uri;
    try {
      uri = URI.create(url);
    } catch (IllegalArgumentException e) {
      return "not a valid URL";
    }
    String scheme = uri.getScheme();
    if (!"https".equals(scheme) && !(allowPrivate && "http".equals(scheme))) {
      return "the URL must use https";
    }
    if (uri.getHost() == null || uri.getUserInfo() != null) {
      return "the URL needs a host and no user name";
    }
    try {
      resolve(uri.getHost());
    } catch (UnknownHostException e) {
      return "the host does not resolve to a public address";
    }
    return null;
  }

  @Override
  public InetAddress[] resolve(String host) throws UnknownHostException {
    InetAddress[] addresses = InetAddress.getAllByName(host);
    for (InetAddress address : addresses) {
      if (!allowPrivate && !isPublic(address)) {
        throw new UnknownHostException("blocked address for " + host);
      }
    }
    return addresses;
  }

  @Override
  public String resolveCanonicalHostname(String host) throws UnknownHostException {
    return host;
  }

  static boolean isPublic(InetAddress address) {
    if (address.isAnyLocalAddress()
        || address.isLoopbackAddress()
        || address.isLinkLocalAddress()
        || address.isSiteLocalAddress()
        || address.isMulticastAddress()) {
      return false;
    }
    byte[] b = address.getAddress();
    int first = b[0] & 0xff;
    int second = b[1] & 0xff;
    if (b.length == 4) {
      return first != 0
          && first < 240
          && !(first == 100 && second >= 64 && second <= 127) // carrier-grade NAT
          && !(first == 192 && second == 0 && (b[2] & 0xff) == 0) // IETF protocol assignments
          && !(first == 198 && (second == 18 || second == 19)); // benchmarking
    }
    // IPv6: global unicast only, without the ranges that tunnel to IPv4 or are for documentation.
    int third = b[2] & 0xff;
    int fourth = b[3] & 0xff;
    boolean teredo = first == 0x20 && second == 0x01 && third == 0 && fourth == 0;
    boolean documentation = first == 0x20 && second == 0x01 && third == 0x0d && fourth == 0xb8;
    boolean sixToFour = first == 0x20 && second == 0x02;
    return (first & 0xe0) == 0x20 && !teredo && !documentation && !sixToFour;
  }
}
