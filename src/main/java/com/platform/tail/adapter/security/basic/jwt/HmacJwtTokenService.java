package com.platform.tail.adapter.security.basic.jwt;

import com.auth0.jwt.JWT;
import com.auth0.jwt.JWTCreator;
import com.auth0.jwt.JWTVerifier;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.exceptions.JWTVerificationException;
import com.auth0.jwt.interfaces.DecodedJWT;
import com.platform.tail.core.membership.domain.MembershipRole;
import com.platform.tail.core.organization.domain.OrganizationId;
import com.platform.tail.core.organization.domain.OrganizationType;
import com.platform.tail.core.user.domain.ActorMembership;
import com.platform.tail.core.user.domain.AuthenticatedUser;
import com.platform.tail.core.user.domain.UserId;
import com.platform.tail.core.user.domain.Username;
import com.platform.tail.core.user.outport.JwtTokenService;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

public final class HmacJwtTokenService implements JwtTokenService {
  private final Algorithm algorithm;
  private final JWTVerifier verifier;
  private final Clock clock;
  private final long expiresInSeconds;
  private final String issuer;

  public HmacJwtTokenService(String secret, String issuer, long expiresInSeconds) {
    this(secret, issuer, expiresInSeconds, Clock.systemUTC());
  }

  public HmacJwtTokenService(String secret, String issuer, long expiresInSeconds, Clock clock) {
    Objects.requireNonNull(secret, "secret");
    this.issuer = Objects.requireNonNull(issuer, "issuer");
    this.clock = Objects.requireNonNull(clock, "clock");

    if (expiresInSeconds <= 0) {
      throw new IllegalArgumentException("expiresInSeconds must be > 0");
    }
    this.expiresInSeconds = expiresInSeconds;

    this.algorithm = Algorithm.HMAC256(secret);
    this.verifier = JWT.require(algorithm).withIssuer(this.issuer).build();
  }

  @Override
  public String issue(AuthenticatedUser user) {
    Objects.requireNonNull(user, "user");

    Instant now = clock.instant();
    Instant exp = now.plusSeconds(expiresInSeconds);

    JWTCreator.Builder builder = JWT.create()
        .withIssuer(issuer)
        .withSubject(user.userId().value().toString())
        .withClaim("username", user.username().value())
        .withIssuedAt(now)
        .withExpiresAt(exp);

    if (!user.memberships().isEmpty()) {
      List<Map<String, String>> membershipClaims = user.memberships().stream()
          .map(m -> Map.of(
              "orgId", m.organizationId().value().toString(),
              "orgType", m.organizationType().name(),
              "role", m.role().name()
          ))
          .toList();
      builder.withClaim("memberships", membershipClaims);
    }

    return builder.sign(algorithm);
  }

  @Override
  public Optional<AuthenticatedUser> verify(String token) {
    Objects.requireNonNull(token, "token");

    try {
      DecodedJWT jwt = verifier.verify(token);
      UUID userId = UUID.fromString(jwt.getSubject());
      String username = jwt.getClaim("username").asString();
      if (username == null) {
        return Optional.empty();
      }

      List<ActorMembership> memberships = decodeMemberships(jwt);

      return Optional.of(new AuthenticatedUser(UserId.of(userId), Username.of(username), memberships));
    } catch (JWTVerificationException | IllegalArgumentException e) {
      return Optional.empty();
    }
  }

  private static List<ActorMembership> decodeMemberships(DecodedJWT jwt) {
    var claim = jwt.getClaim("memberships");
    if (claim.isNull() || claim.isMissing()) {
      return List.of();
    }

    List<?> raw = claim.asList(Object.class);
    if (raw == null) {
      return List.of();
    }

    List<ActorMembership> result = new ArrayList<>(raw.size());
    for (Object item : raw) {
      if (!(item instanceof Map<?, ?> map)) {
        continue;
      }
      Object orgId = map.get("orgId");
      Object orgType = map.get("orgType");
      Object role = map.get("role");
      if (orgId instanceof String orgIdStr && orgType instanceof String orgTypeStr && role instanceof String roleStr) {
        result.add(new ActorMembership(
            OrganizationId.of(UUID.fromString(orgIdStr)),
            OrganizationType.valueOf(orgTypeStr),
            MembershipRole.valueOf(roleStr)
        ));
      }
    }
    return List.copyOf(result);
  }
}
