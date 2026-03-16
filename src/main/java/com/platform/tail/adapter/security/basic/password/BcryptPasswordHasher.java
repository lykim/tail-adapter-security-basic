package com.platform.tail.adapter.security.basic.password;

import com.platform.tail.core.user.domain.PasswordHash;
import com.platform.tail.core.user.outport.PasswordHasher;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import java.util.Objects;

public final class BcryptPasswordHasher implements PasswordHasher {
  private final BCryptPasswordEncoder encoder;

  public BcryptPasswordHasher() {
    this(new BCryptPasswordEncoder());
  }

  public BcryptPasswordHasher(BCryptPasswordEncoder encoder) {
    this.encoder = Objects.requireNonNull(encoder, "encoder");
  }

  @Override
  public PasswordHash hash(String plainPassword) {
    Objects.requireNonNull(plainPassword, "plainPassword");
    if (plainPassword.isBlank()) {
      throw new IllegalArgumentException("Password must not be blank");
    }
    return PasswordHash.of(encoder.encode(plainPassword));
  }

  @Override
  public boolean matches(String plainPassword, PasswordHash passwordHash) {
    Objects.requireNonNull(plainPassword, "plainPassword");
    Objects.requireNonNull(passwordHash, "passwordHash");
    String stored = passwordHash.value();
    if (stored.startsWith("$2y$")) {
      stored = "$2a$" + stored.substring("$2y$".length());
    }
    return encoder.matches(plainPassword, stored);
  }
}
