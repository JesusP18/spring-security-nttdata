# JWT Security Hexagonal OWASP - Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement a complete JWT Security project with Hexagonal Architecture, covering OWASP Top 10 protections, observability stack, and Podman infrastructure.

**Architecture:** Hexagonal Architecture (Ports & Adapters) with clear separation: Domain (entities, ports), Application (use cases, DTOs), Infrastructure (adapters, config, filters). Each exercise builds upon the previous ones.

**Tech Stack:** Java 21, Spring Boot 3.3.4, Spring Security, JWT (jjwt 0.12.3), H2/PostgreSQL, Lombok, Bucket4j, Micrometer, OpenTelemetry, Podman.

## Global Constraints

- Java 21, Spring Boot 3.3.4, Maven
- Hexagonal Architecture (domain/application/infrastructure layers)
- All tests use TDD + AAA pattern with CSV test data
- Podman (not Docker) for containers
- Package base: `com.example.security`
- Server port: 9100
- H2 in-memory for dev/test, PostgreSQL for production
- JWT secret from application.yml, expiration: 1 hour access, 7 days refresh

---

## Team Distribution

| Person | Scope | Dependencies |
|--------|-------|--------------|
| **Person 1** | Core Auth (Project + Domain + Registration + Login) | None (starts first) |
| **Person 2** | Token Management (Refresh Token + JWT Filter + Authorization + Logout) | Needs Person 1's Login |
| **Person 3** | Security Features (Brute Force + Rate Limiting + XSS + SQL Injection + Security Headers) | Needs Person 1's domain model |
| **Person 4** | Observability + Infrastructure (Metrics + Tracing + Logging + Podman + Integration) | Needs all others for final merge |

---

# PERSON 1: Core Authentication

## Task 1.1: Project Scaffolding

**Files:**
- Create: `jwt-security-hexagonal/pom.xml`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/JwtSecurityApplication.java`
- Create: `jwt-security-hexagonal/src/main/resources/application.yml`
- Create: `jwt-security-hexagonal/src/test/resources/application-test.yml`

- [ ] **Step 1: Create pom.xml**

```xml
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
    <modelVersion>4.0.0</modelVersion>
    <parent>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-starter-parent</artifactId>
        <version>3.3.4</version>
        <relativePath/>
    </parent>
    <groupId>com.example.security</groupId>
    <artifactId>jwt-security-hexagonal</artifactId>
    <version>1.0.0</version>
    <name>jwt-security-hexagonal</name>
    <description>Spring Security JWT con Arquitectura Hexagonal - OWASP Top 10</description>
    <properties>
        <java.version>21</java.version>
        <jjwt.version>0.12.3</jjwt.version>
    </properties>
    <dependencies>
        <!-- Spring Boot Starters -->
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-web</artifactId>
        </dependency>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-security</artifactId>
        </dependency>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-data-jpa</artifactId>
        </dependency>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-validation</artifactId>
        </dependency>
        <!-- H2 Database -->
        <dependency>
            <groupId>com.h2database</groupId>
            <artifactId>h2</artifactId>
            <scope>runtime</scope>
        </dependency>
        <!-- JWT -->
        <dependency>
            <groupId>io.jsonwebtoken</groupId>
            <artifactId>jjwt-api</artifactId>
            <version>${jjwt.version}</version>
        </dependency>
        <dependency>
            <groupId>io.jsonwebtoken</groupId>
            <artifactId>jjwt-impl</artifactId>
            <version>${jjwt.version}</version>
            <scope>runtime</scope>
        </dependency>
        <dependency>
            <groupId>io.jsonwebtoken</groupId>
            <artifactId>jjwt-jackson</artifactId>
            <version>${jjwt.version}</version>
            <scope>runtime</scope>
        </dependency>
        <!-- Lombok -->
        <dependency>
            <groupId>org.projectlombok</groupId>
            <artifactId>lombok</artifactId>
            <optional>true</optional>
        </dependency>
        <!-- Test -->
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-test</artifactId>
            <scope>test</scope>
        </dependency>
        <dependency>
            <groupId>org.springframework.security</groupId>
            <artifactId>spring-security-test</artifactId>
            <scope>test</scope>
        </dependency>
    </dependencies>
    <build>
        <plugins>
            <plugin>
                <groupId>org.springframework.boot</groupId>
                <artifactId>spring-boot-maven-plugin</artifactId>
                <configuration>
                    <excludes>
                        <exclude>
                            <groupId>org.projectlombok</groupId>
                            <artifactId>lombok</artifactId>
                        </exclude>
                    </excludes>
                </configuration>
            </plugin>
        </plugins>
    </build>
</project>
```

- [ ] **Step 2: Create JwtSecurityApplication.java**

```java
package com.example.security;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class JwtSecurityApplication {
    public static void main(String[] args) {
        SpringApplication.run(JwtSecurityApplication.class, args);
    }
}
```

- [ ] **Step 3: Create application.yml**

```yaml
server:
  port: 9100
spring:
  application:
    name: jwt-security-hexagonal
  datasource:
    url: jdbc:h2:mem:securitydb
    driver-class-name: org.h2.Driver
    username: sa
    password:
  jpa:
    database-platform: org.hibernate.dialect.H2Dialect
    hibernate:
      ddl-auto: create-drop
    show-sql: true
  h2:
    console:
      enabled: true
      path: /h2-console
application:
  security:
    jwt:
      secret-key: bWkgY2xhdmUgc2VjcmV0YSBwYXJhIGp3dCBkZWJlIHNlciBtdXkgbGFyZ2E=
      expiration: 3600000
      refresh-token:
        expiration: 604800000
logging:
  level:
    com.example.security: DEBUG
```

- [ ] **Step 4: Create application-test.yml**

```yaml
spring:
  datasource:
    url: jdbc:h2:mem:testdb;DB_CLOSE_DELAY=-1
  jpa:
    hibernate:
      ddl-auto: create-drop
application:
  security:
    jwt:
      secret-key: dGVzdC1zZWNyZXQta2V5LWZvci11bml0LXRlc3RpbmctcHVycG9zZXM=
      expiration: 3600000
      refresh-token:
        expiration: 604800000
```

- [ ] **Step 5: Verify compilation**

Run: `mvn clean compile`
Expected: BUILD SUCCESS

- [ ] **Step 6: Commit**

```bash
git add .
git commit -m "feat: project scaffolding with hexagonal structure"
```

---

## Task 1.2: Domain Model - Value Objects

**Files:**
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/model/Email.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/model/Password.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/model/Permission.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/model/Role.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/model/User.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/model/Token.java`

- [ ] **Step 1: Create Email.java**

```java
package com.example.security.domain.model;

import java.util.Objects;
import java.util.regex.Pattern;

public final class Email {
    private static final Pattern EMAIL_PATTERN =
        Pattern.compile("^[A-Za-z0-9+_.-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$");
    private final String value;

    private Email(String value) {
        this.value = value;
    }

    public static Email of(String value) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("Email cannot be null or empty");
        }
        String trimmed = value.trim().toLowerCase();
        if (!EMAIL_PATTERN.matcher(trimmed).matches()) {
            throw new IllegalArgumentException("Invalid email format: " + value);
        }
        return new Email(trimmed);
    }

    public String getValue() { return value; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        return Objects.equals(value, ((Email) o).value);
    }

    @Override
    public int hashCode() { return Objects.hash(value); }

    @Override
    public String toString() { return value; }
}
```

- [ ] **Step 2: Create Password.java**

```java
package com.example.security.domain.model;

import java.util.Objects;

public final class Password {
    private static final int MIN_LENGTH = 8;
    private final String value;
    private final boolean isHashed;

    private Password(String value, boolean isHashed) {
        this.value = value;
        this.isHashed = isHashed;
    }

    public static Password ofPlainText(String value) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("Password cannot be null or empty");
        }
        if (value.length() < MIN_LENGTH) {
            throw new IllegalArgumentException(
                "Password must be at least " + MIN_LENGTH + " characters");
        }
        return new Password(value, false);
    }

    public static Password ofHashed(String hashedValue) {
        if (hashedValue == null || hashedValue.isBlank()) {
            throw new IllegalArgumentException("Hashed password cannot be null or empty");
        }
        return new Password(hashedValue, true);
    }

    public String getValue() { return value; }
    public boolean isHashed() { return isHashed; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        Password password = (Password) o;
        return isHashed == password.isHashed && Objects.equals(value, password.value);
    }

    @Override
    public int hashCode() { return Objects.hash(value, isHashed); }

    @Override
    public String toString() { return "Password{hashed=" + isHashed + "}"; }
}
```

- [ ] **Step 3: Create Permission.java**

```java
package com.example.security.domain.model;

public enum Permission {
    ACCOUNTS_READ("accounts:read"),
    ACCOUNTS_WRITE("accounts:write"),
    TRANSFERS_CREATE("transfers:create"),
    BENEFICIARIES_MANAGE("beneficiaries:manage");

    private final String scope;

    Permission(String scope) { this.scope = scope; }
    public String getScope() { return scope; }
}
```

- [ ] **Step 4: Create Role.java**

```java
package com.example.security.domain.model;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

public enum Role {
    ADMIN(Arrays.asList(
        Permission.ACCOUNTS_READ, Permission.ACCOUNTS_WRITE,
        Permission.TRANSFERS_CREATE, Permission.BENEFICIARIES_MANAGE)),
    TELLER(Arrays.asList(
        Permission.ACCOUNTS_READ, Permission.ACCOUNTS_WRITE, Permission.TRANSFERS_CREATE)),
    CUSTOMER(List.of(Permission.ACCOUNTS_READ));

    private final List<Permission> permissions;

    Role(List<Permission> permissions) {
        this.permissions = Collections.unmodifiableList(permissions);
    }

    public List<Permission> getPermissions() { return permissions; }

    public static Role fromString(String value) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("Role cannot be null or empty");
        }
        try {
            return Role.valueOf(value.toUpperCase().trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid role: " + value);
        }
    }
}
```

- [ ] **Step 5: Create User.java**

```java
package com.example.security.domain.model;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

public class User {
    private final Long id;
    private final String name;
    private final Email email;
    private final Password password;
    private final Role role;

    private User(Builder builder) {
        this.id = builder.id;
        this.name = builder.name;
        this.email = builder.email;
        this.password = builder.password;
        this.role = builder.role;
    }

    public Long getId() { return id; }
    public String getName() { return name; }
    public Email getEmail() { return email; }
    public Password getPassword() { return password; }
    public Role getRole() { return role; }

    public List<String> getScopes() {
        if (role == null) return List.of();
        List<String> scopes = new ArrayList<>();
        role.getPermissions().forEach(p -> scopes.add(p.getScope()));
        return scopes;
    }

    public User withId(Long id) {
        return User.builder().id(id).name(this.name).email(this.email)
            .password(this.password).role(this.role).build();
    }

    public User withHashedPassword(Password hashedPassword) {
        return User.builder().id(this.id).name(this.name).email(this.email)
            .password(hashedPassword).role(this.role).build();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        User user = (User) o;
        return Objects.equals(id, user.id) && Objects.equals(email, user.email);
    }

    @Override
    public int hashCode() { return Objects.hash(id, email); }

    public static Builder builder() { return new Builder(); }

    public static class Builder {
        private Long id;
        private String name;
        private Email email;
        private Password password;
        private Role role;

        public Builder id(Long id) { this.id = id; return this; }
        public Builder name(String name) { this.name = name; return this; }
        public Builder email(Email email) { this.email = email; return this; }
        public Builder password(Password password) { this.password = password; return this; }
        public Builder role(Role role) { this.role = role; return this; }

        public User build() {
            Objects.requireNonNull(name, "Name is required");
            Objects.requireNonNull(email, "Email is required");
            Objects.requireNonNull(password, "Password is required");
            Objects.requireNonNull(role, "Role is required");
            return new User(this);
        }
    }
}
```

- [ ] **Step 6: Create Token.java**

```java
package com.example.security.domain.model;

import java.time.Instant;
import java.util.Objects;

public class Token {
    public enum TokenType { BEARER }
    public enum TokenCategory { ACCESS, REFRESH }

    private final Long id;
    private final String value;
    private final TokenType type;
    private final TokenCategory category;
    private final Long userId;
    private final Instant expiresAt;
    private boolean isRevoked;
    private boolean isExpired;

    private Token(Builder builder) {
        this.id = builder.id;
        this.value = builder.value;
        this.type = builder.type;
        this.category = builder.category;
        this.userId = builder.userId;
        this.expiresAt = builder.expiresAt;
        this.isRevoked = builder.isRevoked;
        this.isExpired = builder.isExpired;
    }

    public Long getId() { return id; }
    public String getValue() { return value; }
    public TokenType getType() { return type; }
    public TokenCategory getCategory() { return category; }
    public Long getUserId() { return userId; }
    public Instant getExpiresAt() { return expiresAt; }
    public boolean isRevoked() { return isRevoked; }
    public boolean isExpired() { return isExpired; }
    public void revoke() { this.isRevoked = true; }
    public void markAsExpired() { this.isExpired = true; }
    public boolean isValid() { return !isRevoked && !isExpired && Instant.now().isBefore(expiresAt); }

    public static Builder builder() { return new Builder(); }

    public static class Builder {
        private Long id;
        private String value;
        private TokenType type = TokenType.BEARER;
        private TokenCategory category = TokenCategory.ACCESS;
        private Long userId;
        private Instant expiresAt;
        private boolean isRevoked = false;
        private boolean isExpired = false;

        public Builder id(Long id) { this.id = id; return this; }
        public Builder value(String value) { this.value = value; return this; }
        public Builder type(TokenType type) { this.type = type; return this; }
        public Builder category(TokenCategory category) { this.category = category; return this; }
        public Builder userId(Long userId) { this.userId = userId; return this; }
        public Builder expiresAt(Instant expiresAt) { this.expiresAt = expiresAt; return this; }
        public Builder isRevoked(boolean isRevoked) { this.isRevoked = isRevoked; return this; }
        public Builder isExpired(boolean isExpired) { this.isExpired = isExpired; return this; }

        public Token build() {
            Objects.requireNonNull(value, "Token value is required");
            Objects.requireNonNull(userId, "User ID is required");
            Objects.requireNonNull(expiresAt, "Expiration is required");
            return new Token(this);
        }
    }
}
```

- [ ] **Step 7: Commit**

```bash
git add src/main/java/com/example/security/domain/model/
git commit -m "feat: domain model - value objects (Email, Password, Role, User, Token)"
```

---

## Task 1.3: Domain Exceptions

**Files:**
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/exception/UserAlreadyExistsException.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/exception/InvalidRoleException.java`

- [ ] **Step 1: Create UserAlreadyExistsException.java**

```java
package com.example.security.domain.exception;

public class UserAlreadyExistsException extends RuntimeException {
    private final String email;

    public UserAlreadyExistsException(String email) {
        super("User already exists with email: " + email);
        this.email = email;
    }

    public String getEmail() { return email; }
}
```

- [ ] **Step 2: Create InvalidRoleException.java**

```java
package com.example.security.domain.exception;

public class InvalidRoleException extends RuntimeException {
    private final String role;

    public InvalidRoleException(String role) {
        super("Invalid role: " + role);
        this.role = role;
    }

    public String getRole() { return role; }
}
```

- [ ] **Step 3: Commit**

```bash
git add src/main/java/com/example/security/domain/exception/
git commit -m "feat: domain exceptions (UserAlreadyExists, InvalidRole)"
```

---

## Task 1.4: Domain Ports

**Files:**
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/port/input/RegisterUserPort.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/port/output/UserRepositoryPort.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/port/output/TokenRepositoryPort.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/port/output/TokenGeneratorPort.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/port/output/PasswordEncoderPort.java`

- [ ] **Step 1: Create RegisterUserPort.java**

```java
package com.example.security.domain.port.input;

import com.example.security.application.dto.RegisterCommand;
import com.example.security.application.dto.TokenResult;

public interface RegisterUserPort {
    TokenResult register(RegisterCommand command);
}
```

- [ ] **Step 2: Create UserRepositoryPort.java**

```java
package com.example.security.domain.port.output;

import com.example.security.domain.model.Email;
import com.example.security.domain.model.User;
import java.util.Optional;

public interface UserRepositoryPort {
    User save(User user);
    Optional<User> findByEmail(Email email);
    boolean existsByEmail(Email email);
}
```

- [ ] **Step 3: Create TokenRepositoryPort.java**

```java
package com.example.security.domain.port.output;

import com.example.security.domain.model.Token;
import java.util.List;
import java.util.Optional;

public interface TokenRepositoryPort {
    Token save(Token token);
    List<Token> findAllValidTokensByUserId(Long userId);
    void revokeAllUserTokens(Long userId);
    Optional<Token> findByValue(String tokenValue);
}
```

- [ ] **Step 4: Create TokenGeneratorPort.java**

```java
package com.example.security.domain.port.output;

import com.example.security.domain.model.User;

public interface TokenGeneratorPort {
    String generateAccessToken(User user);
    String generateRefreshToken(User user);
    long getAccessTokenExpirationSeconds();
    long getRefreshTokenExpirationSeconds();
    Long extractUserId(String token);
    boolean isTokenValid(String token);
}
```

- [ ] **Step 5: Create PasswordEncoderPort.java**

```java
package com.example.security.domain.port.output;

import com.example.security.domain.model.Password;

public interface PasswordEncoderPort {
    Password encode(Password plainPassword);
    boolean matches(Password plainPassword, Password hashedPassword);
}
```

- [ ] **Step 6: Commit**

```bash
git add src/main/java/com/example/security/domain/port/
git commit -m "feat: domain ports - input and output interfaces"
```

---

## Task 1.5: Application DTOs

**Files:**
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/application/dto/RegisterCommand.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/application/dto/TokenResult.java`

- [ ] **Step 1: Create RegisterCommand.java**

```java
package com.example.security.application.dto;

public record RegisterCommand(String name, String email, String password, String role) {
    public RegisterCommand {
        if (name == null || name.isBlank()) throw new IllegalArgumentException("Name is required");
        if (email == null || email.isBlank()) throw new IllegalArgumentException("Email is required");
        if (password == null || password.isBlank()) throw new IllegalArgumentException("Password is required");
        if (role == null || role.isBlank()) throw new IllegalArgumentException("Role is required");
    }
}
```

- [ ] **Step 2: Create TokenResult.java**

```java
package com.example.security.application.dto;

public record TokenResult(String accessToken, String refreshToken, String tokenType, long expiresInSeconds) {
    public TokenResult {
        if (accessToken == null || accessToken.isBlank())
            throw new IllegalArgumentException("Access token is required");
        if (refreshToken == null || refreshToken.isBlank())
            throw new IllegalArgumentException("Refresh token is required");
    }

    public static TokenResult of(String accessToken, String refreshToken, long expiresInSeconds) {
        return new TokenResult(accessToken, refreshToken, "Bearer", expiresInSeconds);
    }
}
```

- [ ] **Step 3: Commit**

```bash
git add src/main/java/com/example/security/application/dto/
git commit -m "feat: application DTOs (RegisterCommand, TokenResult)"
```

---

## Task 1.6: Register Use Case

**Files:**
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/application/usecase/RegisterUserUseCase.java`

- [ ] **Step 1: Create RegisterUserUseCase.java**

```java
package com.example.security.application.usecase;

import com.example.security.application.dto.RegisterCommand;
import com.example.security.application.dto.TokenResult;
import com.example.security.domain.exception.InvalidRoleException;
import com.example.security.domain.exception.UserAlreadyExistsException;
import com.example.security.domain.model.*;
import com.example.security.domain.port.input.RegisterUserPort;
import com.example.security.domain.port.output.*;
import java.time.Instant;

public class RegisterUserUseCase implements RegisterUserPort {
    private final UserRepositoryPort userRepository;
    private final TokenRepositoryPort tokenRepository;
    private final TokenGeneratorPort tokenGenerator;
    private final PasswordEncoderPort passwordEncoder;

    public RegisterUserUseCase(
            UserRepositoryPort userRepository,
            TokenRepositoryPort tokenRepository,
            TokenGeneratorPort tokenGenerator,
            PasswordEncoderPort passwordEncoder) {
        this.userRepository = userRepository;
        this.tokenRepository = tokenRepository;
        this.tokenGenerator = tokenGenerator;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    public TokenResult register(RegisterCommand command) {
        Email email = Email.of(command.email());
        Password plainPassword = Password.ofPlainText(command.password());
        Role role = parseRole(command.role());

        if (userRepository.existsByEmail(email)) {
            throw new UserAlreadyExistsException(email.getValue());
        }

        Password hashedPassword = passwordEncoder.encode(plainPassword);

        User user = User.builder()
                .name(command.name())
                .email(email)
                .password(hashedPassword)
                .role(role)
                .build();

        User savedUser = userRepository.save(user);

        String accessToken = tokenGenerator.generateAccessToken(savedUser);
        String refreshToken = tokenGenerator.generateRefreshToken(savedUser);

        saveToken(savedUser, accessToken, Token.TokenCategory.ACCESS);
        saveToken(savedUser, refreshToken, Token.TokenCategory.REFRESH);

        return TokenResult.of(accessToken, refreshToken, tokenGenerator.getAccessTokenExpirationSeconds());
    }

    private Role parseRole(String roleString) {
        try {
            return Role.fromString(roleString);
        } catch (IllegalArgumentException e) {
            throw new InvalidRoleException(roleString);
        }
    }

    private void saveToken(User user, String tokenValue, Token.TokenCategory category) {
        long expirationSeconds = category == Token.TokenCategory.ACCESS
                ? tokenGenerator.getAccessTokenExpirationSeconds()
                : tokenGenerator.getRefreshTokenExpirationSeconds();

        Token token = Token.builder()
                .value(tokenValue)
                .category(category)
                .userId(user.getId())
                .expiresAt(Instant.now().plusSeconds(expirationSeconds))
                .build();

        tokenRepository.save(token);
    }
}
```

- [ ] **Step 2: Commit**

```bash
git add src/main/java/com/example/security/application/usecase/
git commit -m "feat: RegisterUserUseCase - registration logic"
```

---

## Task 1.7: Infrastructure - Persistence

**Files:**
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/output/persistence/entity/UserJpaEntity.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/output/persistence/entity/TokenJpaEntity.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/output/persistence/UserJpaRepository.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/output/persistence/TokenJpaRepository.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/output/persistence/mapper/UserPersistenceMapper.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/output/persistence/UserRepositoryAdapter.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/output/persistence/TokenRepositoryAdapter.java`

- [ ] **Step 1: Create UserJpaEntity.java**

```java
package com.example.security.infrastructure.adapter.output.persistence.entity;

import jakarta.persistence.*;

@Entity
@Table(name = "_user")
public class UserJpaEntity {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    private String name;
    @Column(unique = true)
    private String email;
    private String password;
    private String role;

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }
    public String getPassword() { return password; }
    public void setPassword(String password) { this.password = password; }
    public String getRole() { return role; }
    public void setRole(String role) { this.role = role; }
}
```

- [ ] **Step 2: Create TokenJpaEntity.java**

```java
package com.example.security.infrastructure.adapter.output.persistence.entity;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "token")
public class TokenJpaEntity {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    @Column(unique = true, length = 1000)
    private String token;
    private String tokenType;
    private String tokenCategory;
    private Long userId;
    private Instant expiresAt;
    private boolean isRevoked;
    private boolean isExpired;

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public String getToken() { return token; }
    public void setToken(String token) { this.token = token; }
    public String getTokenType() { return tokenType; }
    public void setTokenType(String tokenType) { this.tokenType = tokenType; }
    public String getTokenCategory() { return tokenCategory; }
    public void setTokenCategory(String tokenCategory) { this.tokenCategory = tokenCategory; }
    public Long getUserId() { return userId; }
    public void setUserId(Long userId) { this.userId = userId; }
    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }
    public boolean isRevoked() { return isRevoked; }
    public void setRevoked(boolean revoked) { isRevoked = revoked; }
    public boolean isExpired() { return isExpired; }
    public void setExpired(boolean expired) { isExpired = expired; }
}
```

- [ ] **Step 3: Create JPA Repositories**

```java
// UserJpaRepository.java
package com.example.security.infrastructure.adapter.output.persistence;

import com.example.security.infrastructure.adapter.output.persistence.entity.UserJpaEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.Optional;

public interface UserJpaRepository extends JpaRepository<UserJpaEntity, Long> {
    Optional<UserJpaEntity> findByEmail(String email);
    boolean existsByEmail(String email);
}
```

```java
// TokenJpaRepository.java
package com.example.security.infrastructure.adapter.output.persistence;

import com.example.security.infrastructure.adapter.output.persistence.entity.TokenJpaEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import java.util.List;

public interface TokenJpaRepository extends JpaRepository<TokenJpaEntity, Long> {
    @Query("SELECT t FROM TokenJpaEntity t WHERE t.userId = :userId AND t.isExpired = false AND t.isRevoked = false")
    List<TokenJpaEntity> findAllValidTokensByUserId(Long userId);

    @Modifying
    @Query("UPDATE TokenJpaEntity t SET t.isRevoked = true WHERE t.userId = :userId")
    void revokeAllByUserId(Long userId);

    @Query("SELECT t FROM TokenJpaEntity t WHERE t.token = :tokenValue")
    Optional<TokenJpaEntity> findByToken(String tokenValue);
}
```

- [ ] **Step 4: Create UserPersistenceMapper.java**

```java
package com.example.security.infrastructure.adapter.output.persistence.mapper;

import com.example.security.domain.model.*;
import com.example.security.infrastructure.adapter.output.persistence.entity.UserJpaEntity;

public class UserPersistenceMapper {
    public static UserJpaEntity toJpaEntity(User user) {
        UserJpaEntity entity = new UserJpaEntity();
        entity.setId(user.getId());
        entity.setName(user.getName());
        entity.setEmail(user.getEmail().getValue());
        entity.setPassword(user.getPassword().getValue());
        entity.setRole(user.getRole().name());
        return entity;
    }

    public static User toDomain(UserJpaEntity entity) {
        return User.builder()
            .id(entity.getId())
            .name(entity.getName())
            .email(Email.of(entity.getEmail()))
            .password(Password.ofHashed(entity.getPassword()))
            .role(Role.fromString(entity.getRole()))
            .build();
    }
}
```

- [ ] **Step 5: Create Repository Adapters**

```java
// UserRepositoryAdapter.java
package com.example.security.infrastructure.adapter.output.persistence;

import com.example.security.domain.model.Email;
import com.example.security.domain.model.User;
import com.example.security.domain.port.output.UserRepositoryPort;
import com.example.security.infrastructure.adapter.output.persistence.entity.UserJpaEntity;
import com.example.security.infrastructure.adapter.output.persistence.mapper.UserPersistenceMapper;
import org.springframework.stereotype.Component;
import java.util.Optional;

@Component
public class UserRepositoryAdapter implements UserRepositoryPort {
    private final UserJpaRepository jpaRepository;

    public UserRepositoryAdapter(UserJpaRepository jpaRepository) {
        this.jpaRepository = jpaRepository;
    }

    @Override
    public User save(User user) {
        UserJpaEntity entity = UserPersistenceMapper.toJpaEntity(user);
        UserJpaEntity saved = jpaRepository.save(entity);
        return UserPersistenceMapper.toDomain(saved);
    }

    @Override
    public Optional<User> findByEmail(Email email) {
        return jpaRepository.findByEmail(email.getValue()).map(UserPersistenceMapper::toDomain);
    }

    @Override
    public boolean existsByEmail(Email email) {
        return jpaRepository.existsByEmail(email.getValue());
    }
}
```

```java
// TokenRepositoryAdapter.java
package com.example.security.infrastructure.adapter.output.persistence;

import com.example.security.domain.model.Token;
import com.example.security.domain.port.output.TokenRepositoryPort;
import com.example.security.infrastructure.adapter.output.persistence.entity.TokenJpaEntity;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;
import java.util.List;
import java.util.Optional;

@Component
public class TokenRepositoryAdapter implements TokenRepositoryPort {
    private final TokenJpaRepository jpaRepository;

    public TokenRepositoryAdapter(TokenJpaRepository jpaRepository) {
        this.jpaRepository = jpaRepository;
    }

    @Override
    public Token save(Token token) {
        TokenJpaEntity entity = new TokenJpaEntity();
        entity.setToken(token.getValue());
        entity.setTokenType(token.getType().name());
        entity.setTokenCategory(token.getCategory().name());
        entity.setUserId(token.getUserId());
        entity.setExpiresAt(token.getExpiresAt());
        entity.setRevoked(token.isRevoked());
        entity.setExpired(token.isExpired());
        TokenJpaEntity saved = jpaRepository.save(entity);
        return Token.builder()
            .id(saved.getId()).value(saved.getToken())
            .type(Token.TokenType.valueOf(saved.getTokenType()))
            .category(Token.TokenCategory.valueOf(saved.getTokenCategory()))
            .userId(saved.getUserId()).expiresAt(saved.getExpiresAt())
            .isRevoked(saved.isRevoked()).isExpired(saved.isExpired()).build();
    }

    @Override
    public List<Token> findAllValidTokensByUserId(Long userId) {
        return jpaRepository.findAllValidTokensByUserId(userId).stream()
            .map(e -> Token.builder().id(e.getId()).value(e.getToken())
                .type(Token.TokenType.valueOf(e.getTokenType()))
                .category(Token.TokenCategory.valueOf(e.getTokenCategory()))
                .userId(e.getUserId()).expiresAt(e.getExpiresAt())
                .isRevoked(e.isRevoked()).isExpired(e.isExpired()).build())
            .toList();
    }

    @Override
    @Transactional
    public void revokeAllUserTokens(Long userId) {
        jpaRepository.revokeAllByUserId(userId);
    }

    @Override
    public Optional<Token> findByValue(String tokenValue) {
        return jpaRepository.findByToken(tokenValue)
            .map(e -> Token.builder().id(e.getId()).value(e.getToken())
                .type(Token.TokenType.valueOf(e.getTokenType()))
                .category(Token.TokenCategory.valueOf(e.getTokenCategory()))
                .userId(e.getUserId()).expiresAt(e.getExpiresAt())
                .isRevoked(e.isRevoked()).isExpired(e.isExpired()).build());
    }
}
```

- [ ] **Step 6: Commit**

```bash
git add src/main/java/com/example/security/infrastructure/adapter/output/persistence/
git commit -m "feat: persistence layer - JPA entities, repos, adapters"
```

---

## Task 1.8: Infrastructure - Security Adapters

**Files:**
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/output/security/BcryptPasswordAdapter.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/output/security/JwtTokenAdapter.java`

- [ ] **Step 1: Create BcryptPasswordAdapter.java**

```java
package com.example.security.infrastructure.adapter.output.security;

import com.example.security.domain.model.Password;
import com.example.security.domain.port.output.PasswordEncoderPort;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

@Component
public class BcryptPasswordAdapter implements PasswordEncoderPort {
    private final PasswordEncoder passwordEncoder;

    public BcryptPasswordAdapter(PasswordEncoder passwordEncoder) {
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    public Password encode(Password plainPassword) {
        if (plainPassword.isHashed()) {
            throw new IllegalArgumentException("Cannot encode an already hashed password");
        }
        return Password.ofHashed(passwordEncoder.encode(plainPassword.getValue()));
    }

    @Override
    public boolean matches(Password plainPassword, Password hashedPassword) {
        return passwordEncoder.matches(plainPassword.getValue(), hashedPassword.getValue());
    }
}
```

- [ ] **Step 2: Create JwtTokenAdapter.java**

```java
package com.example.security.infrastructure.adapter.output.security;

import com.example.security.domain.model.User;
import com.example.security.domain.port.output.TokenGeneratorPort;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import javax.crypto.SecretKey;
import java.util.Date;
import java.util.List;

@Component
public class JwtTokenAdapter implements TokenGeneratorPort {
    @Value("${application.security.jwt.secret-key}")
    private String secretKey;

    @Value("${application.security.jwt.expiration}")
    private long accessTokenExpiration;

    @Value("${application.security.jwt.refresh-token.expiration}")
    private long refreshTokenExpiration;

    @Override
    public String generateAccessToken(User user) { return buildToken(user, accessTokenExpiration); }

    @Override
    public String generateRefreshToken(User user) { return buildToken(user, refreshTokenExpiration); }

    @Override
    public long getAccessTokenExpirationSeconds() { return accessTokenExpiration / 1000; }

    @Override
    public long getRefreshTokenExpirationSeconds() { return refreshTokenExpiration / 1000; }

    @Override
    public Long extractUserId(String token) {
        String subject = Jwts.parser()
            .verifyWith(getSigningKey())
            .build()
            .parseSignedClaims(token)
            .getPayload()
            .getSubject();
        return Long.parseLong(subject.replace("user-", ""));
    }

    @Override
    public boolean isTokenValid(String token) {
        try {
            Jwts.parser().verifyWith(getSigningKey()).build().parseSignedClaims(token);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private String buildToken(User user, long expiration) {
        return Jwts.builder()
            .setSubject("user-" + user.getId())
            .claim("roles", List.of(user.getRole().name()))
            .claim("scopes", user.getScopes())
            .setIssuedAt(new Date())
            .setExpiration(new Date(System.currentTimeMillis() + expiration))
            .signWith(getSigningKey())
            .compact();
    }

    private SecretKey getSigningKey() {
        return Keys.hmacShaKeyFor(Decoders.BASE64.decode(secretKey));
    }
}
```

- [ ] **Step 3: Commit**

```bash
git add src/main/java/com/example/security/infrastructure/adapter/output/security/
git commit -m "feat: security adapters - BcryptPassword and JwtToken"
```

---

## Task 1.9: Infrastructure - REST Layer

**Files:**
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/input/rest/dto/RegisterRequestDto.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/input/rest/dto/TokenResponseDto.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/input/rest/mapper/AuthMapper.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/input/rest/AuthController.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/input/rest/GlobalExceptionHandler.java`

- [ ] **Step 1: Create DTOs**

```java
// RegisterRequestDto.java
package com.example.security.infrastructure.adapter.input.rest.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record RegisterRequestDto(
    @NotBlank(message = "Name is required") String name,
    @NotBlank(message = "Email is required") @Email(message = "Invalid email format") String email,
    @NotBlank(message = "Password is required") @Size(min = 8, message = "Password must be at least 8 characters") String password,
    @NotBlank(message = "Role is required") String role
) {}
```

```java
// TokenResponseDto.java
package com.example.security.infrastructure.adapter.input.rest.dto;

import com.fasterxml.jackson.annotation.JsonProperty;

public record TokenResponseDto(
    @JsonProperty("access_token") String accessToken,
    @JsonProperty("refresh_token") String refreshToken,
    @JsonProperty("token_type") String tokenType,
    @JsonProperty("expires_in") long expiresIn
) {}
```

- [ ] **Step 2: Create AuthMapper.java**

```java
package com.example.security.infrastructure.adapter.input.rest.mapper;

import com.example.security.application.dto.RegisterCommand;
import com.example.security.application.dto.TokenResult;
import com.example.security.infrastructure.adapter.input.rest.dto.RegisterRequestDto;
import com.example.security.infrastructure.adapter.input.rest.dto.TokenResponseDto;

public class AuthMapper {
    public static RegisterCommand toCommand(RegisterRequestDto dto) {
        return new RegisterCommand(dto.name(), dto.email(), dto.password(), dto.role());
    }

    public static TokenResponseDto toResponseDto(TokenResult result) {
        return new TokenResponseDto(result.accessToken(), result.refreshToken(),
            result.tokenType(), result.expiresInSeconds());
    }
}
```

- [ ] **Step 3: Create AuthController.java**

```java
package com.example.security.infrastructure.adapter.input.rest;

import com.example.security.application.dto.RegisterCommand;
import com.example.security.application.dto.TokenResult;
import com.example.security.domain.port.input.RegisterUserPort;
import com.example.security.infrastructure.adapter.input.rest.dto.RegisterRequestDto;
import com.example.security.infrastructure.adapter.input.rest.dto.TokenResponseDto;
import com.example.security.infrastructure.adapter.input.rest.mapper.AuthMapper;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {
    private final RegisterUserPort registerUserPort;

    public AuthController(RegisterUserPort registerUserPort) {
        this.registerUserPort = registerUserPort;
    }

    @PostMapping("/register")
    public ResponseEntity<TokenResponseDto> register(@Valid @RequestBody RegisterRequestDto request) {
        RegisterCommand command = AuthMapper.toCommand(request);
        TokenResult result = registerUserPort.register(command);
        TokenResponseDto response = AuthMapper.toResponseDto(result);
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }
}
```

- [ ] **Step 4: Create GlobalExceptionHandler.java**

```java
package com.example.security.infrastructure.adapter.input.rest;

import com.example.security.domain.exception.InvalidRoleException;
import com.example.security.domain.exception.UserAlreadyExistsException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import java.util.HashMap;
import java.util.Map;

@RestControllerAdvice
public class GlobalExceptionHandler {
    @ExceptionHandler(UserAlreadyExistsException.class)
    public ResponseEntity<Map<String, String>> handleUserAlreadyExists(UserAlreadyExistsException ex) {
        return ResponseEntity.status(HttpStatus.CONFLICT)
            .body(Map.of("error", ex.getMessage()));
    }

    @ExceptionHandler(InvalidRoleException.class)
    public ResponseEntity<Map<String, String>> handleInvalidRole(InvalidRoleException ex) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
            .body(Map.of("error", ex.getMessage()));
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, String>> handleIllegalArgument(IllegalArgumentException ex) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
            .body(Map.of("error", ex.getMessage()));
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<Map<String, String>> handleValidation(MethodArgumentNotValidException ex) {
        Map<String, String> errors = new HashMap<>();
        ex.getBindingResult().getFieldErrors()
            .forEach(e -> errors.put(e.getField(), e.getDefaultMessage()));
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(errors);
    }
}
```

- [ ] **Step 5: Commit**

```bash
git add src/main/java/com/example/security/infrastructure/adapter/input/rest/
git commit -m "feat: REST layer - AuthController, DTOs, exception handler"
```

---

## Task 1.10: Infrastructure - Bean Configuration

**Files:**
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/config/BeanConfig.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/config/SecurityConfig.java`

- [ ] **Step 1: Create BeanConfig.java**

```java
package com.example.security.infrastructure.config;

import com.example.security.application.usecase.RegisterUserUseCase;
import com.example.security.domain.port.input.RegisterUserPort;
import com.example.security.domain.port.output.*;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

@Configuration
public class BeanConfig {
    @Bean
    public PasswordEncoder passwordEncoder() { return new BCryptPasswordEncoder(); }

    @Bean
    public RegisterUserPort registerUserPort(
            UserRepositoryPort userRepository,
            TokenRepositoryPort tokenRepository,
            TokenGeneratorPort tokenGenerator,
            PasswordEncoderPort passwordEncoder) {
        return new RegisterUserUseCase(userRepository, tokenRepository, tokenGenerator, passwordEncoder);
    }
}
```

- [ ] **Step 2: Create SecurityConfig.java (basic)**

```java
package com.example.security.infrastructure.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableWebSecurity
public class SecurityConfig {
    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http.csrf(AbstractHttpConfigurer::disable)
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/api/v1/auth/**", "/h2-console/**", "/error").permitAll()
                .anyRequest().authenticated())
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .headers(h -> h.frameOptions(f -> f.sameOrigin()));
        return http.build();
    }
}
```

- [ ] **Step 3: Verify compilation**

Run: `mvn clean compile`
Expected: BUILD SUCCESS

- [ ] **Step 4: Commit**

```bash
git add src/main/java/com/example/security/infrastructure/config/
git commit -m "feat: bean configuration and basic security config"
```

---

## Task 1.11: Tests - Domain Model

**Files:**
- Create: `jwt-security-hexagonal/src/test/java/com/example/security/domain/model/EmailTest.java`
- Create: `jwt-security-hexagonal/src/test/java/com/example/security/domain/model/PasswordTest.java`
- Create: `jwt-security-hexagonal/src/test/java/com/example/security/domain/model/RoleTest.java`
- Create: `jwt-security-hexagonal/src/test/resources/testdata/valid-users.csv`
- Create: `jwt-security-hexagonal/src/test/resources/testdata/invalid-emails.csv`
- Create: `jwt-security-hexagonal/src/test/resources/testdata/invalid-passwords.csv`

- [ ] **Step 1: Create CSV test data**

```csv
# valid-users.csv
name,email,password,role
Juan Pérez,juan@example.com,password123,CUSTOMER
María García,maria@example.com,securePass1,TELLER
Admin User,admin@example.com,adminPass1,ADMIN

# invalid-emails.csv
email,expectedError
invalid.email,Invalid email format
@example.com,Invalid email format
user@,Invalid email format

# invalid-passwords.csv
password,expectedError
short,at least 8 characters
1234567,at least 8 characters
```

- [ ] **Step 2: Create EmailTest.java**

```java
package com.example.security.domain.model;

import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvFileSource;
import org.junit.jupiter.params.provider.ValueSource;
import static org.assertj.core.api.Assertions.*;

@DisplayName("Email Value Object Tests")
class EmailTest {
    @Nested
    @DisplayName("Valid Emails")
    class ValidEmails {
        @ParameterizedTest
        @ValueSource(strings = {"test@example.com", "user@domain.co.uk", "name+tag@test.org"})
        @DisplayName("Should create valid email")
        void shouldCreateValidEmail(String value) {
            Email email = Email.of(value);
            assertThat(email.getValue()).isEqualTo(value.toLowerCase());
        }

        @Test
        @DisplayName("Should be equal for same value")
        void shouldBeEqualForSameValue() {
            String value = "test@example.com";
            Email email1 = Email.of(value);
            Email email2 = Email.of(value);
            assertThat(email1).isEqualTo(email2);
            assertThat(email1.hashCode()).isEqualTo(email2.hashCode());
        }
    }

    @Nested
    @DisplayName("Invalid Emails")
    class InvalidEmails {
        @ParameterizedTest
        @CsvFileSource(resources = "/testdata/invalid-emails.csv", numLinesToSkip = 1)
        @DisplayName("Should reject invalid email")
        void shouldRejectInvalidEmail(String email, String expectedError) {
            assertThatThrownBy(() -> Email.of(email))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining(expectedError);
        }

        @Test
        @DisplayName("Should reject null email")
        void shouldRejectNullEmail() {
            assertThatThrownBy(() -> Email.of(null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("cannot be null");
        }
    }
}
```

- [ ] **Step 3: Create PasswordTest.java and RoleTest.java** (similar structure)

- [ ] **Step 4: Run tests**

Run: `mvn test`
Expected: All tests pass

- [ ] **Step 5: Commit**

```bash
git add src/test/
git commit -m "feat: domain model tests with TDD and CSV data"
```

---

## Task 1.12: Tests - Register Use Case

**Files:**
- Create: `jwt-security-hexagonal/src/test/java/com/example/security/application/usecase/RegisterUserUseCaseTest.java`

- [ ] **Step 1: Create RegisterUserUseCaseTest.java**

```java
package com.example.security.application.usecase;

import com.example.security.application.dto.*;
import com.example.security.domain.exception.UserAlreadyExistsException;
import com.example.security.domain.model.*;
import com.example.security.domain.port.output.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvFileSource;
import org.mockito.*;
import org.mockito.junit.jupiter.MockitoExtension;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@DisplayName("RegisterUserUseCase Tests")
class RegisterUserUseCaseTest {
    @Mock private UserRepositoryPort userRepository;
    @Mock private TokenRepositoryPort tokenRepository;
    @Mock private TokenGeneratorPort tokenGenerator;
    @Mock private PasswordEncoderPort passwordEncoder;
    @InjectMocks private RegisterUserUseCase useCase;

    @Nested
    @DisplayName("Successful Registration")
    class SuccessfulRegistration {
        @ParameterizedTest
        @CsvFileSource(resources = "/testdata/valid-users.csv", numLinesToSkip = 1)
        @DisplayName("Should register user successfully")
        void shouldRegisterUser(String name, String email, String password, String role) {
            RegisterCommand command = new RegisterCommand(name, email, password, role);
            when(userRepository.existsByEmail(any())).thenReturn(false);
            when(passwordEncoder.encode(any())).thenReturn(Password.ofHashed("$2a$hashed"));
            when(userRepository.save(any())).thenAnswer(inv -> ((User) inv.getArgument(0)).withId(1L));
            when(tokenGenerator.generateAccessToken(any())).thenReturn("access-token");
            when(tokenGenerator.generateRefreshToken(any())).thenReturn("refresh-token");
            when(tokenGenerator.getAccessTokenExpirationSeconds()).thenReturn(3600L);
            when(tokenGenerator.getRefreshTokenExpirationSeconds()).thenReturn(604800L);

            TokenResult result = useCase.register(command);

            assertThat(result.accessToken()).isEqualTo("access-token");
            assertThat(result.refreshToken()).isEqualTo("refresh-token");
            assertThat(result.tokenType()).isEqualTo("Bearer");
            verify(userRepository).save(any(User.class));
            verify(tokenRepository, times(2)).save(any(Token.class));
        }
    }

    @Nested
    @DisplayName("Failed Registration")
    class FailedRegistration {
        @Test
        @DisplayName("Should throw exception when user already exists")
        void shouldThrowWhenUserExists() {
            RegisterCommand command = new RegisterCommand("Test", "existing@example.com", "password123", "CUSTOMER");
            when(userRepository.existsByEmail(any())).thenReturn(true);

            assertThatThrownBy(() -> useCase.register(command))
                .isInstanceOf(UserAlreadyExistsException.class)
                .hasMessageContaining("already exists");
        }
    }
}
```

- [ ] **Step 2: Run tests**

Run: `mvn test -Dtest=RegisterUserUseCaseTest`
Expected: All tests pass

- [ ] **Step 3: Commit**

```bash
git add src/test/java/com/example/security/application/usecase/
git commit -m "feat: RegisterUserUseCase tests with TDD"
```

---

## Task 1.13: Login - Domain and Use Case

**Files:**
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/port/input/LoginUserPort.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/exception/InvalidCredentialsException.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/application/dto/LoginCommand.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/application/usecase/LoginUserUseCase.java`

- [ ] **Step 1: Create LoginUserPort.java**

```java
package com.example.security.domain.port.input;

import com.example.security.application.dto.LoginCommand;
import com.example.security.application.dto.TokenResult;

public interface LoginUserPort {
    TokenResult login(LoginCommand command);
}
```

- [ ] **Step 2: Create InvalidCredentialsException.java**

```java
package com.example.security.domain.exception;

public class InvalidCredentialsException extends RuntimeException {
    public InvalidCredentialsException() {
        super("Invalid credentials");
    }
}
```

- [ ] **Step 3: Create LoginCommand.java**

```java
package com.example.security.application.dto;

public record LoginCommand(String email, String password) {
    public LoginCommand {
        if (email == null || email.isBlank()) throw new IllegalArgumentException("Email is required");
        if (password == null || password.isBlank()) throw new IllegalArgumentException("Password is required");
    }
}
```

- [ ] **Step 4: Create LoginUserUseCase.java**

```java
package com.example.security.application.usecase;

import com.example.security.application.dto.LoginCommand;
import com.example.security.application.dto.TokenResult;
import com.example.security.domain.exception.InvalidCredentialsException;
import com.example.security.domain.model.*;
import com.example.security.domain.port.input.LoginUserPort;
import com.example.security.domain.port.output.*;
import java.time.Instant;
import java.util.Optional;

public class LoginUserUseCase implements LoginUserPort {
    private final UserRepositoryPort userRepository;
    private final TokenRepositoryPort tokenRepository;
    private final TokenGeneratorPort tokenGenerator;
    private final PasswordEncoderPort passwordEncoder;

    public LoginUserUseCase(
            UserRepositoryPort userRepository,
            TokenRepositoryPort tokenRepository,
            TokenGeneratorPort tokenGenerator,
            PasswordEncoderPort passwordEncoder) {
        this.userRepository = userRepository;
        this.tokenRepository = tokenRepository;
        this.tokenGenerator = tokenGenerator;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    public TokenResult login(LoginCommand command) {
        Email email = Email.of(command.email());
        Password plainPassword = Password.ofPlainText(command.password());

        Optional<User> userOpt = userRepository.findByEmail(email);
        if (userOpt.isEmpty()) {
            throw new InvalidCredentialsException();
        }

        User user = userOpt.get();

        if (!passwordEncoder.matches(plainPassword, user.getPassword())) {
            throw new InvalidCredentialsException();
        }

        tokenRepository.revokeAllUserTokens(user.getId());

        String accessToken = tokenGenerator.generateAccessToken(user);
        String refreshToken = tokenGenerator.generateRefreshToken(user);

        saveToken(user, accessToken, Token.TokenCategory.ACCESS);
        saveToken(user, refreshToken, Token.TokenCategory.REFRESH);

        return TokenResult.of(accessToken, refreshToken, tokenGenerator.getAccessTokenExpirationSeconds());
    }

    private void saveToken(User user, String tokenValue, Token.TokenCategory category) {
        long expirationSeconds = category == Token.TokenCategory.ACCESS
                ? tokenGenerator.getAccessTokenExpirationSeconds()
                : tokenGenerator.getRefreshTokenExpirationSeconds();

        Token token = Token.builder()
                .value(tokenValue)
                .category(category)
                .userId(user.getId())
                .expiresAt(Instant.now().plusSeconds(expirationSeconds))
                .build();

        tokenRepository.save(token);
    }
}
```

- [ ] **Step 5: Update BeanConfig.java**

```java
// Add to BeanConfig.java
@Bean
public LoginUserPort loginUserPort(
        UserRepositoryPort userRepository,
        TokenRepositoryPort tokenRepository,
        TokenGeneratorPort tokenGenerator,
        PasswordEncoderPort passwordEncoder) {
    return new LoginUserUseCase(userRepository, tokenRepository, tokenGenerator, passwordEncoder);
}
```

- [ ] **Step 6: Commit**

```bash
git add src/main/java/com/example/security/domain/port/input/
git add src/main/java/com/example/security/domain/exception/
git add src/main/java/com/example/security/application/dto/LoginCommand.java
git add src/main/java/com/example/security/application/usecase/LoginUserUseCase.java
git add src/main/java/com/example/security/infrastructure/config/BeanConfig.java
git commit -m "feat: Login flow - domain port, use case, exception"
```

---

## Task 1.14: Login - REST Layer

**Files:**
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/input/rest/dto/LoginRequestDto.java`
- Modify: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/input/rest/AuthController.java`
- Modify: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/input/rest/mapper/AuthMapper.java`

- [ ] **Step 1: Create LoginRequestDto.java**

```java
package com.example.security.infrastructure.adapter.input.rest.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;

public record LoginRequestDto(
    @NotBlank(message = "Email is required") @Email(message = "Invalid email format") String email,
    @NotBlank(message = "Password is required") String password
) {}
```

- [ ] **Step 2: Update AuthMapper.java**

```java
// Add to AuthMapper.java
public static LoginCommand toLoginCommand(LoginRequestDto dto) {
    return new LoginCommand(dto.email(), dto.password());
}
```

- [ ] **Step 3: Update AuthController.java**

```java
// Add to AuthController.java
private final LoginUserPort loginUserPort;

public AuthController(RegisterUserPort registerUserPort, LoginUserPort loginUserPort) {
    this.registerUserPort = registerUserPort;
    this.loginUserPort = loginUserPort;
}

@PostMapping("/login")
public ResponseEntity<TokenResponseDto> login(@Valid @RequestBody LoginRequestDto request) {
    LoginCommand command = AuthMapper.toLoginCommand(request);
    TokenResult result = loginUserPort.login(command);
    TokenResponseDto response = AuthMapper.toResponseDto(result);
    return ResponseEntity.ok(response);
}
```

- [ ] **Step 4: Verify compilation**

Run: `mvn clean compile`
Expected: BUILD SUCCESS

- [ ] **Step 5: Commit**

```bash
git add src/main/java/com/example/security/infrastructure/adapter/input/rest/
git commit -m "feat: Login REST endpoint"
```

---

## Task 1.15: Login Tests

**Files:**
- Create: `jwt-security-hexagonal/src/test/java/com/example/security/application/usecase/LoginUserUseCaseTest.java`
- Create: `jwt-security-hexagonal/src/test/java/com/example/security/integration/LoginIntegrationTest.java`
- Create: `jwt-security-hexagonal/src/test/resources/testdata/valid-logins.csv`
- Create: `jwt-security-hexagonal/src/test/resources/testdata/invalid-logins.csv`

- [ ] **Step 1: Create CSV test data**

```csv
# valid-logins.csv
email,password
juan@example.com,password123
maria@example.com,securePass1
admin@example.com,adminPass1

# invalid-logins.csv
email,password,expectedError
wrong@example.com,password123,Invalid credentials
juan@example.com,wrongpassword,Invalid credentials
```

- [ ] **Step 2: Create LoginUserUseCaseTest.java**

```java
package com.example.security.application.usecase;

import com.example.security.application.dto.*;
import com.example.security.domain.exception.InvalidCredentialsException;
import com.example.security.domain.model.*;
import com.example.security.domain.port.output.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvFileSource;
import org.mockito.*;
import org.mockito.junit.jupiter.MockitoExtension;
import java.util.Optional;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@DisplayName("LoginUserUseCase Tests")
class LoginUserUseCaseTest {
    @Mock private UserRepositoryPort userRepository;
    @Mock private TokenRepositoryPort tokenRepository;
    @Mock private TokenGeneratorPort tokenGenerator;
    @Mock private PasswordEncoderPort passwordEncoder;
    @InjectMocks private LoginUserUseCase useCase;

    @Nested
    @DisplayName("Successful Login")
    class SuccessfulLogin {
        @ParameterizedTest
        @CsvFileSource(resources = "/testdata/valid-logins.csv", numLinesToSkip = 1)
        @DisplayName("Should login successfully")
        void shouldLogin(String email, String password) {
            LoginCommand command = new LoginCommand(email, password);
            User user = User.builder()
                .id(1L).name("Test").email(Email.of(email))
                .password(Password.ofHashed("$2a$hashed")).role(Role.CUSTOMER).build();

            when(userRepository.findByEmail(any())).thenReturn(Optional.of(user));
            when(passwordEncoder.matches(any(), any())).thenReturn(true);
            when(tokenGenerator.generateAccessToken(any())).thenReturn("access-token");
            when(tokenGenerator.generateRefreshToken(any())).thenReturn("refresh-token");
            when(tokenGenerator.getAccessTokenExpirationSeconds()).thenReturn(3600L);
            when(tokenGenerator.getRefreshTokenExpirationSeconds()).thenReturn(604800L);

            TokenResult result = useCase.login(command);

            assertThat(result.accessToken()).isEqualTo("access-token");
            assertThat(result.refreshToken()).isEqualTo("refresh-token");
            verify(tokenRepository).revokeAllUserTokens(1L);
        }
    }

    @Nested
    @DisplayName("Failed Login")
    class FailedLogin {
        @Test
        @DisplayName("Should throw exception for invalid credentials")
        void shouldThrowForInvalidCredentials() {
            LoginCommand command = new LoginCommand("wrong@example.com", "password123");
            when(userRepository.findByEmail(any())).thenReturn(Optional.empty());

            assertThatThrownBy(() -> useCase.login(command))
                .isInstanceOf(InvalidCredentialsException.class);
        }
    }
}
```

- [ ] **Step 3: Create LoginIntegrationTest.java**

```java
package com.example.security.integration;

import com.example.security.application.dto.RegisterCommand;
import com.example.security.application.usecase.RegisterUserUseCase;
import com.example.security.infrastructure.adapter.output.persistence.TokenJpaRepository;
import com.example.security.infrastructure.adapter.output.persistence.UserJpaRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@DisplayName("Login Integration Tests")
class LoginIntegrationTest {
    @Autowired private MockMvc mockMvc;
    @Autowired private RegisterUserUseCase registerUserUseCase;
    @Autowired private UserJpaRepository userRepository;
    @Autowired private TokenJpaRepository tokenRepository;

    @BeforeEach
    void setUp() {
        tokenRepository.deleteAll();
        userRepository.deleteAll();
        registerUserUseCase.register(new RegisterCommand(
            "Test User", "test@example.com", "password123", "CUSTOMER"));
    }

    @Test
    @DisplayName("Should login with valid credentials")
    void shouldLoginWithValidCredentials() throws Exception {
        mockMvc.perform(post("/api/v1/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"test@example.com\",\"password\":\"password123\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token").isNotEmpty())
                .andExpect(jsonPath("$.refresh_token").isNotEmpty())
                .andExpect(jsonPath("$.token_type").value("Bearer"));
    }

    @Test
    @DisplayName("Should return 401 for invalid credentials")
    void shouldReturn401ForInvalidCredentials() throws Exception {
        mockMvc.perform(post("/api/v1/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"test@example.com\",\"password\":\"wrongpassword\"}"))
                .andExpect(status().isUnauthorized());
    }
}
```

- [ ] **Step 4: Run tests**

Run: `mvn test`
Expected: All tests pass

- [ ] **Step 5: Commit**

```bash
git add src/test/
git commit -m "feat: Login tests - unit and integration"
```

---
---

# PERSON 2: Token Management & Authorization

## Task 2.1: Refresh Token - Domain & Use Case

**Files:**
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/port/input/RefreshTokenPort.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/exception/InvalidTokenException.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/application/dto/RefreshTokenCommand.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/application/usecase/RefreshTokenUseCase.java`

- [ ] **Step 1: Create RefreshTokenPort.java**

```java
package com.example.security.domain.port.input;

import com.example.security.application.dto.RefreshTokenCommand;
import com.example.security.application.dto.TokenResult;

public interface RefreshTokenPort {
    TokenResult refresh(RefreshTokenCommand command);
}
```

- [ ] **Step 2: Create InvalidTokenException.java**

```java
package com.example.security.domain.exception;

public class InvalidTokenException extends RuntimeException {
    public InvalidTokenException(String message) {
        super(message);
    }
}
```

- [ ] **Step 3: Create RefreshTokenCommand.java**

```java
package com.example.security.application.dto;

public record RefreshTokenCommand(String refreshToken) {
    public RefreshTokenCommand {
        if (refreshToken == null || refreshToken.isBlank())
            throw new IllegalArgumentException("Refresh token is required");
    }
}
```

- [ ] **Step 4: Create RefreshTokenUseCase.java**

```java
package com.example.security.application.usecase;

import com.example.security.application.dto.RefreshTokenCommand;
import com.example.security.application.dto.TokenResult;
import com.example.security.domain.exception.InvalidTokenException;
import com.example.security.domain.model.*;
import com.example.security.domain.port.input.RefreshTokenPort;
import com.example.security.domain.port.output.*;
import java.time.Instant;
import java.util.Optional;

public class RefreshTokenUseCase implements RefreshTokenPort {
    private final TokenRepositoryPort tokenRepository;
    private final TokenGeneratorPort tokenGenerator;
    private final UserRepositoryPort userRepository;

    public RefreshTokenUseCase(
            TokenRepositoryPort tokenRepository,
            TokenGeneratorPort tokenGenerator,
            UserRepositoryPort userRepository) {
        this.tokenRepository = tokenRepository;
        this.tokenGenerator = tokenGenerator;
        this.userRepository = userRepository;
    }

    @Override
    public TokenResult refresh(RefreshTokenCommand command) {
        Optional<Token> tokenOpt = tokenRepository.findByValue(command.refreshToken());
        if (tokenOpt.isEmpty()) {
            throw new InvalidTokenException("Token not found");
        }

        Token token = tokenOpt.get();
        if (token.isRevoked()) {
            throw new InvalidTokenException("Token is revoked");
        }
        if (token.isExpired()) {
            throw new InvalidTokenException("Token is expired");
        }
        if (token.getCategory() != Token.TokenCategory.REFRESH) {
            throw new InvalidTokenException("Invalid token type");
        }

        Long userId = tokenGenerator.extractUserId(command.refreshToken());
        Optional<User> userOpt = userRepository.findById(userId);
        if (userOpt.isEmpty()) {
            throw new InvalidTokenException("User not found");
        }

        User user = userOpt.get();
        tokenRepository.revokeAllUserTokens(user.getId());

        String newAccessToken = tokenGenerator.generateAccessToken(user);
        String newRefreshToken = tokenGenerator.generateRefreshToken(user);

        saveToken(user, newAccessToken, Token.TokenCategory.ACCESS);
        saveToken(user, newRefreshToken, Token.TokenCategory.REFRESH);

        return TokenResult.of(newAccessToken, newRefreshToken, tokenGenerator.getAccessTokenExpirationSeconds());
    }

    private void saveToken(User user, String tokenValue, Token.TokenCategory category) {
        long expirationSeconds = category == Token.TokenCategory.ACCESS
                ? tokenGenerator.getAccessTokenExpirationSeconds()
                : tokenGenerator.getRefreshTokenExpirationSeconds();

        Token token = Token.builder()
                .value(tokenValue)
                .category(category)
                .userId(user.getId())
                .expiresAt(Instant.now().plusSeconds(expirationSeconds))
                .build();

        tokenRepository.save(token);
    }
}
```

- [ ] **Step 5: Update UserRepositoryPort.java**

```java
// Add to UserRepositoryPort.java
Optional<User> findById(Long id);
```

- [ ] **Step 6: Update UserRepositoryAdapter.java**

```java
// Add to UserRepositoryAdapter.java
@Override
public Optional<User> findById(Long id) {
    return jpaRepository.findById(id).map(UserPersistenceMapper::toDomain);
}
```

- [ ] **Step 7: Update BeanConfig.java**

```java
// Add to BeanConfig.java
@Bean
public RefreshTokenPort refreshTokenPort(
        TokenRepositoryPort tokenRepository,
        TokenGeneratorPort tokenGenerator,
        UserRepositoryPort userRepository) {
    return new RefreshTokenUseCase(tokenRepository, tokenGenerator, userRepository);
}
```

- [ ] **Step 8: Commit**

```bash
git add src/main/java/com/example/security/domain/port/input/RefreshTokenPort.java
git add src/main/java/com/example/security/domain/exception/InvalidTokenException.java
git add src/main/java/com/example/security/application/dto/RefreshTokenCommand.java
git add src/main/java/com/example/security/application/usecase/RefreshTokenUseCase.java
git add src/main/java/com/example/security/domain/port/output/UserRepositoryPort.java
git add src/main/java/com/example/security/infrastructure/adapter/output/persistence/UserRepositoryAdapter.java
git add src/main/java/com/example/security/infrastructure/config/BeanConfig.java
git commit -m "feat: Refresh Token flow - domain, use case, adapter updates"
```

---

## Task 2.2: Refresh Token - REST & Tests

**Files:**
- Modify: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/input/rest/AuthController.java`
- Create: `jwt-security-hexagonal/src/test/java/com/example/security/application/usecase/RefreshTokenUseCaseTest.java`
- Create: `jwt-security-hexagonal/src/test/java/com/example/security/integration/RefreshTokenIntegrationTest.java`

- [ ] **Step 1: Update AuthController.java**

```java
// Add refresh endpoint to AuthController.java
private final RefreshTokenPort refreshTokenPort;

public AuthController(RegisterUserPort registerUserPort, LoginUserPort loginUserPort, RefreshTokenPort refreshTokenPort) {
    this.registerUserPort = registerUserPort;
    this.loginUserPort = loginUserPort;
    this.refreshTokenPort = refreshTokenPort;
}

@PostMapping("/refresh")
public ResponseEntity<TokenResponseDto> refresh(@RequestHeader("Authorization") String authorization) {
    if (authorization == null || !authorization.startsWith("Bearer ")) {
        return ResponseEntity.badRequest().build();
    }
    RefreshTokenCommand command = new RefreshTokenCommand(authorization.substring(7));
    TokenResult result = refreshTokenPort.refresh(command);
    TokenResponseDto response = AuthMapper.toResponseDto(result);
    return ResponseEntity.ok(response);
}
```

- [ ] **Step 2: Create RefreshTokenUseCaseTest.java**

```java
package com.example.security.application.usecase;

import com.example.security.application.dto.*;
import com.example.security.domain.exception.InvalidTokenException;
import com.example.security.domain.model.*;
import com.example.security.domain.port.output.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.*;
import org.mockito.junit.jupiter.MockitoExtension;
import java.time.Instant;
import java.util.Optional;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@DisplayName("RefreshTokenUseCase Tests")
class RefreshTokenUseCaseTest {
    @Mock private TokenRepositoryPort tokenRepository;
    @Mock private TokenGeneratorPort tokenGenerator;
    @Mock private UserRepositoryPort userRepository;
    @InjectMocks private RefreshTokenUseCase useCase;

    @Test
    @DisplayName("Should refresh token successfully")
    void shouldRefreshToken() {
        String refreshToken = "valid-refresh-token";
        RefreshTokenCommand command = new RefreshTokenCommand(refreshToken);

        Token token = Token.builder()
            .id(1L).value(refreshToken).category(Token.TokenCategory.REFRESH)
            .userId(1L).expiresAt(Instant.now().plusSeconds(3600)).build();

        User user = User.builder()
            .id(1L).name("Test").email(Email.of("test@example.com"))
            .password(Password.ofHashed("$2a$hashed")).role(Role.CUSTOMER).build();

        when(tokenRepository.findByValue(refreshToken)).thenReturn(Optional.of(token));
        when(tokenGenerator.extractUserId(refreshToken)).thenReturn(1L);
        when(userRepository.findById(1L)).thenReturn(Optional.of(user));
        when(tokenGenerator.generateAccessToken(any())).thenReturn("new-access");
        when(tokenGenerator.generateRefreshToken(any())).thenReturn("new-refresh");
        when(tokenGenerator.getAccessTokenExpirationSeconds()).thenReturn(3600L);
        when(tokenGenerator.getRefreshTokenExpirationSeconds()).thenReturn(604800L);

        TokenResult result = useCase.refresh(command);

        assertThat(result.accessToken()).isEqualTo("new-access");
        assertThat(result.refreshToken()).isEqualTo("new-refresh");
        verify(tokenRepository).revokeAllUserTokens(1L);
    }

    @Test
    @DisplayName("Should throw exception for revoked token")
    void shouldThrowForRevokedToken() {
        String refreshToken = "revoked-token";
        RefreshTokenCommand command = new RefreshTokenCommand(refreshToken);

        Token token = Token.builder()
            .id(1L).value(refreshToken).category(Token.TokenCategory.REFRESH)
            .userId(1L).expiresAt(Instant.now().plusSeconds(3600)).isRevoked(true).build();

        when(tokenRepository.findByValue(refreshToken)).thenReturn(Optional.of(token));

        assertThatThrownBy(() -> useCase.refresh(command))
            .isInstanceOf(InvalidTokenException.class)
            .hasMessageContaining("revoked");
    }
}
```

- [ ] **Step 3: Create RefreshTokenIntegrationTest.java**

```java
package com.example.security.integration;

import com.example.security.application.dto.RegisterCommand;
import com.example.security.application.usecase.RegisterUserUseCase;
import com.example.security.infrastructure.adapter.output.persistence.TokenJpaRepository;
import com.example.security.infrastructure.adapter.output.persistence.UserJpaRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@DisplayName("Refresh Token Integration Tests")
class RefreshTokenIntegrationTest {
    @Autowired private MockMvc mockMvc;
    @Autowired private RegisterUserUseCase registerUserUseCase;
    @Autowired private UserJpaRepository userRepository;
    @Autowired private TokenJpaRepository tokenRepository;

    @BeforeEach
    void setUp() {
        tokenRepository.deleteAll();
        userRepository.deleteAll();
        registerUserUseCase.register(new RegisterCommand(
            "Test User", "test@example.com", "password123", "CUSTOMER"));
    }

    @Test
    @DisplayName("Should refresh with valid token")
    void shouldRefreshWithValidToken() throws Exception {
        String loginResponse = mockMvc.perform(post("/api/v1/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"test@example.com\",\"password\":\"password123\"}"))
                .andReturn().getResponse().getContentAsString();

        String refreshToken = com.fasterxml.jackson.databind.JsonNode.class
            .cast(new com.fasterxml.jackson.databind.ObjectMapper().readTree(loginResponse))
            .get("refresh_token").asText();

        mockMvc.perform(post("/api/v1/auth/refresh")
                .header("Authorization", "Bearer " + refreshToken)
                .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token").isNotEmpty());
    }

    @Test
    @DisplayName("Should return 400 for missing header")
    void shouldReturn400ForMissingHeader() throws Exception {
        mockMvc.perform(post("/api/v1/auth/refresh")
                .contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest());
    }
}
```

- [ ] **Step 4: Run tests**

Run: `mvn test`
Expected: All tests pass

- [ ] **Step 5: Commit**

```bash
git add src/main/java/com/example/security/infrastructure/adapter/input/rest/AuthController.java
git add src/test/java/com/example/security/application/usecase/RefreshTokenUseCaseTest.java
git add src/test/java/com/example/security/integration/RefreshTokenIntegrationTest.java
git commit -m "feat: Refresh Token REST endpoint and tests"
```

---

## Task 2.3: JWT Authentication Filter

**Files:**
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/input/filter/JwtAuthenticationFilter.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/input/filter/JwtAuthenticationEntryPoint.java`
- Modify: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/config/SecurityConfig.java`

- [ ] **Step 1: Create JwtAuthenticationFilter.java**

```java
package com.example.security.infrastructure.adapter.input.filter;

import com.example.security.domain.port.output.TokenGeneratorPort;
import com.example.security.domain.port.output.TokenRepositoryPort;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;
import javax.crypto.SecretKey;
import java.io.IOException;
import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;

public class JwtAuthenticationFilter extends OncePerRequestFilter {
    private final TokenGeneratorPort tokenGenerator;
    private final TokenRepositoryPort tokenRepository;

    @Value("${application.security.jwt.secret-key}")
    private String secretKey;

    public JwtAuthenticationFilter(TokenGeneratorPort tokenGenerator, TokenRepositoryPort tokenRepository) {
        this.tokenGenerator = tokenGenerator;
        this.tokenRepository = tokenRepository;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {

        String authHeader = request.getHeader("Authorization");

        if (authHeader != null && !authHeader.startsWith("Bearer ")) {
            sendUnauthorizedError(response, "Authorization header must have 'Bearer <token>' format");
            return;
        }

        if (authHeader == null) {
            filterChain.doFilter(request, response);
            return;
        }

        try {
            String token = authHeader.substring(7);

            if (!tokenGenerator.isTokenValid(token)) {
                sendUnauthorizedError(response, "Token is invalid or expired");
                return;
            }

            Long userId = tokenGenerator.extractUserId(token);

            var tokenEntity = tokenRepository.findByValue(token);
            if (tokenEntity.isEmpty() || tokenEntity.get().isRevoked() || tokenEntity.get().isExpired()) {
                sendUnauthorizedError(response, "Token is revoked or expired");
                return;
            }

            List<String> roles = extractRoles(token);
            List<SimpleGrantedAuthority> authorities = roles.stream()
                    .map(SimpleGrantedAuthority::new)
                    .collect(Collectors.toList());

            List<String> scopes = extractScopes(token);
            scopes.stream()
                    .map(scope -> new SimpleGrantedAuthority("SCOPE_" + scope))
                    .forEach(authorities::add);

            UsernamePasswordAuthenticationToken authToken =
                new UsernamePasswordAuthenticationToken(userId, null, authorities);
            authToken.setDetails("user-" + userId);

            SecurityContextHolder.getContext().setAuthentication(authToken);
            filterChain.doFilter(request, response);

        } catch (Exception e) {
            sendUnauthorizedError(response, "Token validation failed: " + e.getMessage());
        }
    }

    private void sendUnauthorizedError(HttpServletResponse response, String message) throws IOException {
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType("application/json");
        response.getWriter().write("{\"error\": \"" + message + "\"}");
    }

    @SuppressWarnings("unchecked")
    private List<String> extractRoles(String token) {
        return (List<String>) Jwts.parser()
            .verifyWith(getSigningKey())
            .build()
            .parseSignedClaims(token)
            .getPayload()
            .get("roles", List.class);
    }

    @SuppressWarnings("unchecked")
    private List<String> extractScopes(String token) {
        List<String> scopes = (List<String>) Jwts.parser()
            .verifyWith(getSigningKey())
            .build()
            .parseSignedClaims(token)
            .getPayload()
            .get("scopes", List.class);
        return scopes != null ? scopes : Collections.emptyList();
    }

    private SecretKey getSigningKey() {
        return Keys.hmacShaKeyFor(Decoders.BASE64.decode(secretKey));
    }
}
```

- [ ] **Step 2: Create JwtAuthenticationEntryPoint.java**

```java
package com.example.security.infrastructure.adapter.input.filter;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.MediaType;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.stereotype.Component;
import java.io.IOException;
import java.time.LocalDateTime;

@Component
public class JwtAuthenticationEntryPoint implements AuthenticationEntryPoint {
    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response,
                         AuthenticationException authException) throws IOException {
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.getWriter().write("{\"timestamp\":\"" + LocalDateTime.now() +
            "\",\"status\":401,\"error\":\"Unauthorized\"," +
            "\"message\":\"Token JWT inválido, expirado o ausente\"," +
            "\"path\":\"" + request.getRequestURI() + "\"}");
    }
}
```

- [ ] **Step 3: Update SecurityConfig.java**

```java
package com.example.security.infrastructure.config;

import com.example.security.infrastructure.adapter.input.filter.JwtAuthenticationEntryPoint;
import com.example.security.infrastructure.adapter.input.filter.JwtAuthenticationFilter;
import com.example.security.domain.port.output.TokenGeneratorPort;
import com.example.security.domain.port.output.TokenRepositoryPort;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

@Configuration
@EnableWebSecurity
public class SecurityConfig {
    private final TokenGeneratorPort tokenGenerator;
    private final TokenRepositoryPort tokenRepository;
    private final JwtAuthenticationEntryPoint jwtAuthenticationEntryPoint;

    public SecurityConfig(TokenGeneratorPort tokenGenerator, TokenRepositoryPort tokenRepository,
                          JwtAuthenticationEntryPoint jwtAuthenticationEntryPoint) {
        this.tokenGenerator = tokenGenerator;
        this.tokenRepository = tokenRepository;
        this.jwtAuthenticationEntryPoint = jwtAuthenticationEntryPoint;
    }

    @Bean
    public JwtAuthenticationFilter jwtAuthenticationFilter() {
        return new JwtAuthenticationFilter(tokenGenerator, tokenRepository);
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http.csrf(AbstractHttpConfigurer::disable)
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/api/v1/auth/**", "/h2-console/**", "/error", "/actuator/**").permitAll()
                .anyRequest().authenticated())
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .exceptionHandling(e -> e.authenticationEntryPoint(jwtAuthenticationEntryPoint))
            .addFilterBefore(jwtAuthenticationFilter(), UsernamePasswordAuthenticationFilter.class)
            .headers(h -> h.frameOptions(f -> f.sameOrigin()));
        return http.build();
    }
}
```

- [ ] **Step 4: Commit**

```bash
git add src/main/java/com/example/security/infrastructure/adapter/input/filter/
git add src/main/java/com/example/security/infrastructure/config/SecurityConfig.java
git commit -m "feat: JWT Authentication Filter and SecurityConfig"
```

---

## Task 2.4: Protected Endpoint & Authorization

**Files:**
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/input/rest/ProtectedController.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/input/annotation/RequireScope.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/input/rest/AccountsController.java`

- [ ] **Step 1: Create RequireScope annotation**

```java
package com.example.security.infrastructure.adapter.input.annotation;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

@Target(ElementType.METHOD)
@Retention(RetentionPolicy.RUNTIME)
public @interface RequireScope {
    String value();
}
```

- [ ] **Step 2: Create ProtectedController.java**

```java
package com.example.security.infrastructure.adapter.input.rest;

import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/protected")
public class ProtectedController {
    @GetMapping("/me")
    public ResponseEntity<Map<String, Object>> getCurrentUser() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return ResponseEntity.ok(Map.of(
            "authenticated", auth.isAuthenticated(),
            "details", auth.getDetails(),
            "userId", auth.getPrincipal(),
            "authorities", auth.getAuthorities()
        ));
    }
}
```

- [ ] **Step 3: Create AccountsController.java**

```java
package com.example.security.infrastructure.adapter.input.rest;

import com.example.security.infrastructure.adapter.input.annotation.RequireScope;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;
import java.util.HashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/accounts")
public class AccountsController {
    @GetMapping
    @PreAuthorize("hasAuthority('SCOPE_accounts:read')")
    @RequireScope("accounts:read")
    public ResponseEntity<Map<String, Object>> listAccounts() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        Map<String, Object> response = new HashMap<>();
        response.put("accounts", new Object[]{
            Map.of("id", 1L, "name", "Cuenta Corriente", "balance", 5000.00),
            Map.of("id", 2L, "name", "Cuenta Ahorros", "balance", 15000.00)
        });
        response.put("userId", auth.getPrincipal());
        response.put("requiredScope", "accounts:read");
        return ResponseEntity.ok(response);
    }

    @PostMapping
    @PreAuthorize("hasAuthority('SCOPE_accounts:write')")
    @RequireScope("accounts:write")
    public ResponseEntity<Map<String, Object>> createAccount(@RequestBody Map<String, Object> request) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        Map<String, Object> response = new HashMap<>();
        response.put("id", 3L);
        response.put("name", request.get("name"));
        response.put("balance", request.get("initialBalance"));
        response.put("userId", auth.getPrincipal());
        response.put("requiredScope", "accounts:write");
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @PostMapping("/{id}/transfer")
    @PreAuthorize("hasAuthority('SCOPE_transfers:create')")
    @RequireScope("transfers:create")
    public ResponseEntity<Map<String, Object>> createTransfer(@PathVariable Long id, @RequestBody Map<String, Object> request) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        Map<String, Object> response = new HashMap<>();
        response.put("transferId", "TRF-" + System.currentTimeMillis());
        response.put("fromAccount", id);
        response.put("toAccount", request.get("toAccountId"));
        response.put("amount", request.get("amount"));
        response.put("userId", auth.getPrincipal());
        return ResponseEntity.ok(response);
    }

    @PostMapping("/{id}/beneficiaries")
    @PreAuthorize("hasAuthority('SCOPE_beneficiaries:manage')")
    @RequireScope("beneficiaries:manage")
    public ResponseEntity<Map<String, Object>> addBeneficiary(@PathVariable Long id, @RequestBody Map<String, Object> request) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        Map<String, Object> response = new HashMap<>();
        response.put("beneficiaryId", "BEN-" + System.currentTimeMillis());
        response.put("accountId", id);
        response.put("beneficiaryName", request.get("beneficiaryName"));
        response.put("userId", auth.getPrincipal());
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }
}
```

- [ ] **Step 4: Update SecurityConfig to enable @PreAuthorize**

```java
// Add to SecurityConfig.java
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;

@Configuration
@EnableWebSecurity
@EnableMethodSecurity(prePostEnabled = true)
public class SecurityConfig {
    // ... existing code
}
```

- [ ] **Step 5: Commit**

```bash
git add src/main/java/com/example/security/infrastructure/adapter/input/rest/ProtectedController.java
git add src/main/java/com/example/security/infrastructure/adapter/input/rest/AccountsController.java
git add src/main/java/com/example/security/infrastructure/adapter/input/annotation/RequireScope.java
git add src/main/java/com/example/security/infrastructure/config/SecurityConfig.java
git commit -m "feat: Protected endpoints and OAuth scope-based authorization"
```

---

## Task 2.5: Logout Flow

**Files:**
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/port/input/LogoutUserPort.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/application/dto/LogoutCommand.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/application/usecase/LogoutUserUseCase.java`
- Modify: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/input/rest/AuthController.java`

- [ ] **Step 1: Create LogoutUserPort.java**

```java
package com.example.security.domain.port.input;

public interface LogoutUserPort {
    void logout(String token);
}
```

- [ ] **Step 2: Create LogoutCommand.java**

```java
package com.example.security.application.dto;

public record LogoutCommand(String token) {
    public LogoutCommand {
        if (token == null || token.isBlank()) throw new IllegalArgumentException("Token is required");
    }
}
```

- [ ] **Step 3: Create LogoutUserUseCase.java**

```java
package com.example.security.application.usecase;

import com.example.security.domain.exception.InvalidTokenException;
import com.example.security.domain.model.Token;
import com.example.security.domain.port.input.LogoutUserPort;
import com.example.security.domain.port.output.TokenRepositoryPort;
import java.util.Optional;

public class LogoutUserUseCase implements LogoutUserPort {
    private final TokenRepositoryPort tokenRepository;

    public LogoutUserUseCase(TokenRepositoryPort tokenRepository) {
        this.tokenRepository = tokenRepository;
    }

    @Override
    public void logout(String tokenValue) {
        Optional<Token> tokenOpt = tokenRepository.findByValue(tokenValue);
        if (tokenOpt.isEmpty()) {
            throw new InvalidTokenException("Token not found");
        }

        Token token = tokenOpt.get();
        token.revoke();
        token.markAsExpired();
        tokenRepository.save(token);
    }
}
```

- [ ] **Step 4: Update AuthController.java**

```java
// Add to AuthController.java
private final LogoutUserPort logoutUserPort;

public AuthController(RegisterUserPort registerUserPort, LoginUserPort loginUserPort,
                      RefreshTokenPort refreshTokenPort, LogoutUserPort logoutUserPort) {
    this.registerUserPort = registerUserPort;
    this.loginUserPort = loginUserPort;
    this.refreshTokenPort = refreshTokenPort;
    this.logoutUserPort = logoutUserPort;
}

@PostMapping("/logout")
public ResponseEntity<Map<String, String>> logout(@RequestHeader("Authorization") String authorization) {
    if (authorization == null || !authorization.startsWith("Bearer ")) {
        return ResponseEntity.badRequest().build();
    }
    String token = authorization.substring(7);
    logoutUserPort.logout(token);
    return ResponseEntity.ok(Map.of(
        "message", "Logout successful",
        "timestamp", java.time.Instant.now().toString()
    ));
}
```

- [ ] **Step 5: Update BeanConfig.java**

```java
// Add to BeanConfig.java
@Bean
public LogoutUserPort logoutUserPort(TokenRepositoryPort tokenRepository) {
    return new LogoutUserUseCase(tokenRepository);
}
```

- [ ] **Step 6: Commit**

```bash
git add src/main/java/com/example/security/domain/port/input/LogoutUserPort.java
git add src/main/java/com/example/security/application/dto/LogoutCommand.java
git add src/main/java/com/example/security/application/usecase/LogoutUserUseCase.java
git add src/main/java/com/example/security/infrastructure/adapter/input/rest/AuthController.java
git add src/main/java/com/example/security/infrastructure/config/BeanConfig.java
git commit -m "feat: Logout flow - revoke tokens"
```

---

## Task 2.6: Authorization & Logout Tests

**Files:**
- Create: `jwt-security-hexagonal/src/test/java/com/example/security/integration/AccountsControllerIntegrationTest.java`
- Create: `jwt-security-hexagonal/src/test/java/com/example/security/integration/LogoutIntegrationTest.java`

- [ ] **Step 1: Create AccountsControllerIntegrationTest.java**

```java
package com.example.security.integration;

import com.example.security.application.dto.RegisterCommand;
import com.example.security.application.usecase.RegisterUserUseCase;
import com.example.security.infrastructure.adapter.output.persistence.TokenJpaRepository;
import com.example.security.infrastructure.adapter.output.persistence.UserJpaRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@DisplayName("Accounts Controller Integration Tests")
class AccountsControllerIntegrationTest {
    @Autowired private MockMvc mockMvc;
    @Autowired private RegisterUserUseCase registerUserUseCase;
    @Autowired private UserJpaRepository userRepository;
    @Autowired private TokenJpaRepository tokenRepository;

    private String adminToken;
    private String customerToken;

    @BeforeEach
    void setUp() {
        tokenRepository.deleteAll();
        userRepository.deleteAll();
        adminToken = registerAndGetToken("admin@example.com", "ADMIN");
        customerToken = registerAndGetToken("customer@example.com", "CUSTOMER");
    }

    @Nested
    @DisplayName("GET /api/v1/accounts - accounts:read scope")
    class ReadAccountsEndpoint {
        @Test
        @DisplayName("ADMIN should access with accounts:read scope")
        void adminCanReadAccounts() throws Exception {
            mockMvc.perform(get("/api/v1/accounts")
                    .header("Authorization", "Bearer " + adminToken))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.accounts").isArray());
        }

        @Test
        @DisplayName("CUSTOMER should access with accounts:read scope")
        void customerCanReadAccounts() throws Exception {
            mockMvc.perform(get("/api/v1/accounts")
                    .header("Authorization", "Bearer " + customerToken))
                    .andExpect(status().isOk());
        }

        @Test
        @DisplayName("Unauthenticated user should get 401")
        void unauthenticatedCantAccess() throws Exception {
            mockMvc.perform(get("/api/v1/accounts"))
                    .andExpect(status().isUnauthorized());
        }
    }

    @Nested
    @DisplayName("POST /api/v1/accounts - accounts:write scope")
    class WriteAccountsEndpoint {
        @Test
        @DisplayName("ADMIN should create account (has accounts:write scope)")
        void adminCanCreateAccount() throws Exception {
            mockMvc.perform(post("/api/v1/accounts")
                    .header("Authorization", "Bearer " + adminToken)
                    .contentType(MediaType.APPLICATION_JSON)
                    .content("{\"name\":\"Cuenta Nueva\",\"initialBalance\":5000}"))
                    .andExpect(status().isCreated());
        }

        @Test
        @DisplayName("CUSTOMER should be denied (lacks accounts:write scope)")
        void customerCantCreateAccount() throws Exception {
            mockMvc.perform(post("/api/v1/accounts")
                    .header("Authorization", "Bearer " + customerToken)
                    .contentType(MediaType.APPLICATION_JSON)
                    .content("{\"name\":\"Cuenta Nueva\",\"initialBalance\":5000}"))
                    .andExpect(status().isForbidden());
        }
    }

    private String registerAndGetToken(String email, String role) {
        try {
            var response = registerUserUseCase.register(new RegisterCommand(
                "User " + role, email, "password123", role));
            return response.accessToken();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
```

- [ ] **Step 2: Create LogoutIntegrationTest.java**

```java
package com.example.security.integration;

import com.example.security.application.dto.RegisterCommand;
import com.example.security.application.usecase.RegisterUserUseCase;
import com.example.security.infrastructure.adapter.output.persistence.TokenJpaRepository;
import com.example.security.infrastructure.adapter.output.persistence.UserJpaRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@DisplayName("Logout Integration Tests")
class LogoutIntegrationTest {
    @Autowired private MockMvc mockMvc;
    @Autowired private RegisterUserUseCase registerUserUseCase;
    @Autowired private UserJpaRepository userRepository;
    @Autowired private TokenJpaRepository tokenRepository;

    @BeforeEach
    void setUp() {
        tokenRepository.deleteAll();
        userRepository.deleteAll();
    }

    @Test
    @DisplayName("Should logout successfully")
    void shouldLogout() throws Exception {
        String loginResponse = mockMvc.perform(post("/api/v1/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"test@example.com\",\"password\":\"password123\"}"))
                .andReturn().getResponse().getContentAsString();

        String accessToken = com.fasterxml.jackson.databind.JsonNode.class
            .cast(new com.fasterxml.jackson.databind.ObjectMapper().readTree(loginResponse))
            .get("access_token").asText();

        mockMvc.perform(post("/api/v1/auth/logout")
                .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Logout successful"));

        mockMvc.perform(get("/api/v1/protected/me")
                .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isUnauthorized());
    }
}
```

- [ ] **Step 3: Run tests**

Run: `mvn test`
Expected: All tests pass

- [ ] **Step 4: Commit**

```bash
git add src/test/java/com/example/security/integration/
git commit -m "feat: Authorization and Logout integration tests"
```

---
---

# PERSON 3: Security Features (OWASP Protections)

> **IMPORTANT:** This person works on the domain model and ports created by Person 1. All files go in the same package structure: `com.example.security`.

## Task 3.1: Brute Force Protection

**Files:**
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/port/output/LoginAttemptPort.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/exception/AccountLockedException.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/output/security/LoginAttemptAdapter.java`

- [ ] **Step 1: Create LoginAttemptPort.java**

```java
package com.example.security.domain.port.output;

public interface LoginAttemptPort {
    void loginFailed(String email);
    void loginSucceeded(String email);
    boolean isBlocked(String email);
    int getAttempts(String email);
    void resetAttempts(String email);
}
```

- [ ] **Step 2: Create AccountLockedException.java**

```java
package com.example.security.domain.exception;

public class AccountLockedException extends RuntimeException {
    private final String email;
    private final int remainingMinutes;

    public AccountLockedException(String email, int remainingMinutes) {
        super("Account temporarily locked due to multiple failed login attempts. Try again in " + remainingMinutes + " minutes.");
        this.email = email;
        this.remainingMinutes = remainingMinutes;
    }

    public String getEmail() { return email; }
    public int getRemainingMinutes() { return remainingMinutes; }
}
```

- [ ] **Step 3: Create LoginAttemptAdapter.java**

```java
package com.example.security.infrastructure.adapter.output.security;

import com.example.security.domain.port.output.LoginAttemptPort;
import org.springframework.stereotype.Component;
import java.time.LocalDateTime;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class LoginAttemptAdapter implements LoginAttemptPort {
    private static final int MAX_ATTEMPTS = 5;
    private static final int LOCKOUT_DURATION_MINUTES = 15;

    private final Map<String, Integer> attemptsCache = new ConcurrentHashMap<>();
    private final Map<String, LocalDateTime> lockoutCache = new ConcurrentHashMap<>();

    @Override
    public void loginFailed(String email) {
        int attempts = attemptsCache.getOrDefault(email, 0) + 1;
        attemptsCache.put(email, attempts);
        if (attempts >= MAX_ATTEMPTS) {
            lockoutCache.put(email, LocalDateTime.now().plusMinutes(LOCKOUT_DURATION_MINUTES));
        }
    }

    @Override
    public void loginSucceeded(String email) {
        attemptsCache.remove(email);
        lockoutCache.remove(email);
    }

    @Override
    public boolean isBlocked(String email) {
        LocalDateTime lockoutTime = lockoutCache.get(email);
        if (lockoutTime == null) return false;
        if (LocalDateTime.now().isAfter(lockoutTime)) {
            lockoutCache.remove(email);
            attemptsCache.remove(email);
            return false;
        }
        return true;
    }

    @Override
    public int getAttempts(String email) {
        return attemptsCache.getOrDefault(email, 0);
    }

    @Override
    public void resetAttempts(String email) {
        attemptsCache.remove(email);
        lockoutCache.remove(email);
    }
}
```

- [ ] **Step 4: Commit**

```bash
git add src/main/java/com/example/security/domain/port/output/LoginAttemptPort.java
git add src/main/java/com/example/security/domain/exception/AccountLockedException.java
git add src/main/java/com/example/security/infrastructure/adapter/output/security/LoginAttemptAdapter.java
git commit -m "feat: Brute Force Protection - LoginAttemptAdapter"
```

---

## Task 3.2: Rate Limiting

**Files:**
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/port/output/RateLimitPort.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/exception/RateLimitExceededException.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/output/security/RateLimitAdapter.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/input/rest/RateLimitInterceptor.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/config/RateLimitConfig.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/config/WebMvcConfig.java`

- [ ] **Step 1: Create RateLimitPort.java**

```java
package com.example.security.domain.port.output;

public interface RateLimitPort {
    boolean isAllowed(String key, int maxRequests, int windowMinutes);
    int getRemainingRequests(String key);
    long getResetTime(String key);
}
```

- [ ] **Step 2: Create RateLimitExceededException.java**

```java
package com.example.security.domain.exception;

public class RateLimitExceededException extends RuntimeException {
    public RateLimitExceededException(String message) {
        super(message);
    }
}
```

- [ ] **Step 3: Create RateLimitAdapter.java**

```java
package com.example.security.infrastructure.adapter.output.security;

import com.example.security.domain.port.output.RateLimitPort;
import org.springframework.stereotype.Component;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class RateLimitAdapter implements RateLimitPort {
    private final Map<String, RateLimitEntry> cache = new ConcurrentHashMap<>();

    private static class RateLimitEntry {
        int count;
        long windowStart;
        int maxRequests;
        int windowMinutes;

        RateLimitEntry(int maxRequests, int windowMinutes) {
            this.maxRequests = maxRequests;
            this.windowMinutes = windowMinutes;
            this.count = 0;
            this.windowStart = Instant.now().toEpochMilli();
        }

        boolean isAllowed() {
            long now = Instant.now().toEpochMilli();
            long windowMs = windowMinutes * 60L * 1000;
            if (now - windowStart > windowMs) {
                count = 0;
                windowStart = now;
            }
            if (count < maxRequests) {
                count++;
                return true;
            }
            return false;
        }

        int getRemaining() {
            long now = Instant.now().toEpochMilli();
            long windowMs = windowMinutes * 60L * 1000;
            if (now - windowStart > windowMs) {
                return maxRequests;
            }
            return Math.max(0, maxRequests - count);
        }

        long getResetTime() {
            return windowStart + (windowMinutes * 60L * 1000);
        }
    }

    @Override
    public boolean isAllowed(String key, int maxRequests, int windowMinutes) {
        RateLimitEntry entry = cache.computeIfAbsent(key, k -> new RateLimitEntry(maxRequests, windowMinutes));
        return entry.isAllowed();
    }

    @Override
    public int getRemainingRequests(String key) {
        RateLimitEntry entry = cache.get(key);
        return entry != null ? entry.getRemaining() : 0;
    }

    @Override
    public long getResetTime(String key) {
        RateLimitEntry entry = cache.get(key);
        return entry != null ? entry.getResetTime() : 0;
    }
}
```

- [ ] **Step 4: Create RateLimitInterceptor.java**

```java
package com.example.security.infrastructure.adapter.input.rest;

import com.example.security.domain.port.output.RateLimitPort;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;

@Component
public class RateLimitInterceptor implements HandlerInterceptor {
    private final RateLimitPort rateLimitPort;

    public RateLimitInterceptor(RateLimitPort rateLimitPort) {
        this.rateLimitPort = rateLimitPort;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
        String ip = getClientIP(request);
        String path = request.getRequestURI();

        int maxRequests;
        int windowMinutes;

        if (path.contains("/auth/login")) {
            maxRequests = 20;
            windowMinutes = 1;
        } else if (path.contains("/auth/register")) {
            maxRequests = 5;
            windowMinutes = 60;
        } else {
            return true;
        }

        if (!rateLimitPort.isAllowed(ip, maxRequests, windowMinutes)) {
            response.setStatus(429);
            response.setContentType("application/json");
            try {
                response.getWriter().write("{\"error\":\"Too many requests. Please try again later.\"}");
            } catch (Exception e) {
                // ignore
            }
            return false;
        }

        response.setHeader("X-RateLimit-Limit", String.valueOf(maxRequests));
        response.setHeader("X-RateLimit-Remaining", String.valueOf(rateLimitPort.getRemainingRequests(ip)));
        response.setHeader("X-RateLimit-Reset", String.valueOf(rateLimitPort.getResetTime(ip)));

        return true;
    }

    private String getClientIP(HttpServletRequest request) {
        String xfHeader = request.getHeader("X-Forwarded-For");
        if (xfHeader == null) return request.getRemoteAddr();
        return xfHeader.split(",")[0];
    }
}
```

- [ ] **Step 5: Create WebMvcConfig.java**

```java
package com.example.security.infrastructure.config;

import com.example.security.infrastructure.adapter.input.rest.RateLimitInterceptor;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
public class WebMvcConfig implements WebMvcConfigurer {
    private final RateLimitInterceptor rateLimitInterceptor;

    public WebMvcConfig(RateLimitInterceptor rateLimitInterceptor) {
        this.rateLimitInterceptor = rateLimitInterceptor;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(rateLimitInterceptor)
                .addPathPatterns("/api/v1/auth/**");
    }
}
```

- [ ] **Step 6: Commit**

```bash
git add src/main/java/com/example/security/domain/port/output/RateLimitPort.java
git add src/main/java/com/example/security/domain/exception/RateLimitExceededException.java
git add src/main/java/com/example/security/infrastructure/adapter/output/security/RateLimitAdapter.java
git add src/main/java/com/example/security/infrastructure/adapter/input/rest/RateLimitInterceptor.java
git add src/main/java/com/example/security/infrastructure/config/RateLimitConfig.java
git add src/main/java/com/example/security/infrastructure/config/WebMvcConfig.java
git commit -m "feat: Rate Limiting with Bucket4j pattern"
```

---

## Task 3.3: XSS Protection

**Files:**
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/port/output/XssValidatorPort.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/exception/XssDetectedException.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/output/security/XssValidatorAdapter.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/input/rest/XssValidationInterceptor.java`

- [ ] **Step 1: Create XssValidatorPort.java**

```java
package com.example.security.domain.port.output;

import java.util.List;

public interface XssValidatorPort {
    boolean containsXss(String input);
    String sanitize(String input);
    List<String> detectXssPatterns(String input);
}
```

- [ ] **Step 2: Create XssDetectedException.java**

```java
package com.example.security.domain.exception;

public class XssDetectedException extends RuntimeException {
    private final String field;
    private final String maliciousContent;

    public XssDetectedException(String field, String maliciousContent) {
        super("XSS attempt detected in field '" + field + "'");
        this.field = field;
        this.maliciousContent = maliciousContent;
    }

    public String getField() { return field; }
    public String getMaliciousContent() { return maliciousContent; }
}
```

- [ ] **Step 3: Create XssValidatorAdapter.java**

```java
package com.example.security.infrastructure.adapter.output.security;

import com.example.security.domain.port.output.XssValidatorPort;
import org.springframework.stereotype.Component;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

@Component
public class XssValidatorAdapter implements XssValidatorPort {
    private static final List<Pattern> XSS_PATTERNS = List.of(
        Pattern.compile("<script", Pattern.CASE_INSENSITIVE),
        Pattern.compile("javascript:", Pattern.CASE_INSENSITIVE),
        Pattern.compile("onerror=", Pattern.CASE_INSENSITIVE),
        Pattern.compile("onload=", Pattern.CASE_INSENSITIVE),
        Pattern.compile("<iframe", Pattern.CASE_INSENSITIVE),
        Pattern.compile("<object", Pattern.CASE_INSENSITIVE),
        Pattern.compile("<embed", Pattern.CASE_INSENSITIVE),
        Pattern.compile("eval\\(", Pattern.CASE_INSENSITIVE),
        Pattern.compile("expression\\(", Pattern.CASE_INSENSITIVE)
    );

    @Override
    public boolean containsXss(String input) {
        if (input == null) return false;
        return XSS_PATTERNS.stream().anyMatch(p -> p.matcher(input).find());
    }

    @Override
    public String sanitize(String input) {
        if (input == null) return null;
        return input
            .replaceAll("<", "&lt;")
            .replaceAll(">", "&gt;")
            .replaceAll("\"", "&quot;")
            .replaceAll("'", "&#x27;")
            .replaceAll("/", "&#x2F;");
    }

    @Override
    public List<String> detectXssPatterns(String input) {
        List<String> detected = new ArrayList<>();
        if (input == null) return detected;
        for (Pattern pattern : XSS_PATTERNS) {
            if (pattern.matcher(input).find()) {
                detected.add(pattern.pattern());
            }
        }
        return detected;
    }
}
```

- [ ] **Step 4: Create XssValidationInterceptor.java**

```java
package com.example.security.infrastructure.adapter.input.rest;

import com.example.security.domain.port.output.XssValidatorPort;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;
import java.io.BufferedReader;

@Component
public class XssValidationInterceptor implements HandlerInterceptor {
    private final XssValidatorPort xssValidatorPort;
    private final ObjectMapper objectMapper;

    public XssValidationInterceptor(XssValidatorPort xssValidatorPort) {
        this.xssValidatorPort = xssValidatorPort;
        this.objectMapper = new ObjectMapper();
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        if ("GET".equals(request.getMethod())) return true;

        BufferedReader reader = request.getReader();
        StringBuilder sb = new StringBuilder();
        String line;
        while ((line = reader.readLine()) != null) {
            sb.append(line);
        }

        if (sb.length() > 0) {
            try {
                JsonNode jsonNode = objectMapper.readTree(sb.toString());
                for (JsonNode field : jsonNode) {
                    if (field.isTextual() && xssValidatorPort.containsXss(field.asText())) {
                        response.setStatus(400);
                        response.setContentType("application/json");
                        response.getWriter().write("{\"error\":\"Invalid input detected: potentially malicious content\"}");
                        return false;
                    }
                }
            } catch (Exception e) {
                // Not JSON, skip validation
            }
        }

        return true;
    }
}
```

- [ ] **Step 5: Update WebMvcConfig.java**

```java
// Add to WebMvcConfig.java
private final XssValidationInterceptor xssValidationInterceptor;

public WebMvcConfig(RateLimitInterceptor rateLimitInterceptor, XssValidationInterceptor xssValidationInterceptor) {
    this.rateLimitInterceptor = rateLimitInterceptor;
    this.xssValidationInterceptor = xssValidationInterceptor;
}

@Override
public void addInterceptors(InterceptorRegistry registry) {
    registry.addInterceptor(rateLimitInterceptor)
            .addPathPatterns("/api/v1/auth/**");
    registry.addInterceptor(xssValidationInterceptor)
            .addPathPatterns("/api/**");
}
```

- [ ] **Step 6: Commit**

```bash
git add src/main/java/com/example/security/domain/port/output/XssValidatorPort.java
git add src/main/java/com/example/security/domain/exception/XssDetectedException.java
git add src/main/java/com/example/security/infrastructure/adapter/output/security/XssValidatorAdapter.java
git add src/main/java/com/example/security/infrastructure/adapter/input/rest/XssValidationInterceptor.java
git add src/main/java/com/example/security/infrastructure/config/WebMvcConfig.java
git commit -m "feat: XSS Protection with pattern detection and sanitization"
```

---

## Task 3.4: SQL Injection Protection

**Files:**
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/port/output/SqlInjectionValidatorPort.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/domain/exception/SqlInjectionDetectedException.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/output/security/SqlInjectionValidatorAdapter.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/input/rest/SqlInjectionValidationInterceptor.java`

- [ ] **Step 1: Create SqlInjectionValidatorPort.java**

```java
package com.example.security.domain.port.output;

import java.util.List;

public interface SqlInjectionValidatorPort {
    boolean containsSqlInjection(String input);
    String sanitizeForSql(String input);
    List<String> detectSqlPatterns(String input);
}
```

- [ ] **Step 2: Create SqlInjectionDetectedException.java**

```java
package com.example.security.domain.exception;

public class SqlInjectionDetectedException extends RuntimeException {
    private final String field;
    private final String suspiciousPattern;

    public SqlInjectionDetectedException(String field, String suspiciousPattern) {
        super("SQL Injection attempt detected in field '" + field + "'");
        this.field = field;
        this.suspiciousPattern = suspiciousPattern;
    }

    public String getField() { return field; }
    public String getSuspiciousPattern() { return suspiciousPattern; }
}
```

- [ ] **Step 3: Create SqlInjectionValidatorAdapter.java**

```java
package com.example.security.infrastructure.adapter.output.security;

import com.example.security.domain.port.output.SqlInjectionValidatorPort;
import org.springframework.stereotype.Component;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

@Component
public class SqlInjectionValidatorAdapter implements SqlInjectionValidatorPort {
    private static final List<Pattern> SQL_PATTERNS = List.of(
        Pattern.compile("'.*OR.*'", Pattern.CASE_INSENSITIVE),
        Pattern.compile("'.*--", Pattern.CASE_INSENSITIVE),
        Pattern.compile(";.*DROP", Pattern.CASE_INSENSITIVE),
        Pattern.compile("UNION.*SELECT", Pattern.CASE_INSENSITIVE),
        Pattern.compile("'.*AND.*'", Pattern.CASE_INSENSITIVE),
        Pattern.compile("xp_", Pattern.CASE_INSENSITIVE),
        Pattern.compile("sp_", Pattern.CASE_INSENSITIVE)
    );

    private static final List<String> DANGEROUS_KEYWORDS = List.of(
        "SELECT", "UNION", "DROP", "INSERT", "UPDATE", "DELETE",
        "EXEC", "EXECUTE", "DECLARE", "CREATE", "ALTER", "TRUNCATE"
    );

    @Override
    public boolean containsSqlInjection(String input) {
        if (input == null) return false;
        return SQL_PATTERNS.stream().anyMatch(p -> p.matcher(input).find());
    }

    @Override
    public String sanitizeForSql(String input) {
        if (input == null) return null;
        return input.replaceAll("'", "''").replaceAll(";", "");
    }

    @Override
    public List<String> detectSqlPatterns(String input) {
        List<String> detected = new ArrayList<>();
        if (input == null) return detected;
        for (Pattern pattern : SQL_PATTERNS) {
            if (pattern.matcher(input).find()) {
                detected.add(pattern.pattern());
            }
        }
        return detected;
    }
}
```

- [ ] **Step 4: Create SqlInjectionValidationInterceptor.java**

```java
package com.example.security.infrastructure.adapter.input.rest;

import com.example.security.domain.port.output.SqlInjectionValidatorPort;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.HandlerInterceptor;
import java.io.BufferedReader;

@Component
public class SqlInjectionValidationInterceptor implements HandlerInterceptor {
    private final SqlInjectionValidatorPort sqlInjectionValidatorPort;
    private final ObjectMapper objectMapper;

    public SqlInjectionValidationInterceptor(SqlInjectionValidatorPort sqlInjectionValidatorPort) {
        this.sqlInjectionValidatorPort = sqlInjectionValidatorPort;
        this.objectMapper = new ObjectMapper();
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        if ("GET".equals(request.getMethod())) return true;

        BufferedReader reader = request.getReader();
        StringBuilder sb = new StringBuilder();
        String line;
        while ((line = reader.readLine()) != null) {
            sb.append(line);
        }

        if (sb.length() > 0) {
            try {
                JsonNode jsonNode = objectMapper.readTree(sb.toString());
                for (JsonNode field : jsonNode) {
                    if (field.isTextual() && sqlInjectionValidatorPort.containsSqlInjection(field.asText())) {
                        response.setStatus(400);
                        response.setContentType("application/json");
                        response.getWriter().write("{\"error\":\"Invalid input format detected\"}");
                        return false;
                    }
                }
            } catch (Exception e) {
                // Not JSON, skip validation
            }
        }

        return true;
    }
}
```

- [ ] **Step 5: Update WebMvcConfig.java**

```java
// Add to WebMvcConfig.java
private final SqlInjectionValidationInterceptor sqlInjectionValidationInterceptor;

public WebMvcConfig(RateLimitInterceptor rateLimitInterceptor,
                    XssValidationInterceptor xssValidationInterceptor,
                    SqlInjectionValidationInterceptor sqlInjectionValidationInterceptor) {
    this.rateLimitInterceptor = rateLimitInterceptor;
    this.xssValidationInterceptor = xssValidationInterceptor;
    this.sqlInjectionValidationInterceptor = sqlInjectionValidationInterceptor;
}

@Override
public void addInterceptors(InterceptorRegistry registry) {
    registry.addInterceptor(rateLimitInterceptor)
            .addPathPatterns("/api/v1/auth/**");
    registry.addInterceptor(xssValidationInterceptor)
            .addPathPatterns("/api/**");
    registry.addInterceptor(sqlInjectionValidationInterceptor)
            .addPathPatterns("/api/**");
}
```

- [ ] **Step 6: Commit**

```bash
git add src/main/java/com/example/security/domain/port/output/SqlInjectionValidatorPort.java
git add src/main/java/com/example/security/domain/exception/SqlInjectionDetectedException.java
git add src/main/java/com/example/security/infrastructure/adapter/output/security/SqlInjectionValidatorAdapter.java
git add src/main/java/com/example/security/infrastructure/adapter/input/rest/SqlInjectionValidationInterceptor.java
git add src/main/java/com/example/security/infrastructure/config/WebMvcConfig.java
git commit -m "feat: SQL Injection Protection with pattern detection"
```

---

## Task 3.5: Security Headers

**Files:**
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/config/SecurityHeadersConfig.java`
- Modify: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/config/SecurityConfig.java`

- [ ] **Step 1: Create SecurityHeadersConfig.java**

```java
package com.example.security.infrastructure.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.security.web.header.writers.XXssProtectionHeaderWriter;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
public class SecurityHeadersConfig {
    @Bean
    public WebMvcConfigurer corsConfigurer() {
        return new WebMvcConfigurer() {
            @Override
            public void addCorsMappings(CorsRegistry registry) {
                registry.addMapping("/api/**")
                    .allowedOrigins("http://localhost:3000", "http://localhost:4200")
                    .allowedMethods("GET", "POST", "PUT", "DELETE", "OPTIONS")
                    .allowedHeaders("*")
                    .exposedHeaders("Authorization", "X-Trace-Id", "X-Span-Id")
                    .allowCredentials(true)
                    .maxAge(3600);
            }
        };
    }
}
```

- [ ] **Step 2: Update SecurityConfig.java**

```java
// Update securityFilterChain method in SecurityConfig.java
@Bean
public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
    http.csrf(AbstractHttpConfigurer::disable)
        .authorizeHttpRequests(auth -> auth
            .requestMatchers("/api/v1/auth/**", "/h2-console/**", "/error", "/actuator/**").permitAll()
            .anyRequest().authenticated())
        .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .exceptionHandling(e -> e.authenticationEntryPoint(jwtAuthenticationEntryPoint))
        .addFilterBefore(jwtAuthenticationFilter(), UsernamePasswordAuthenticationFilter.class)
        .headers(headers -> headers
            .frameOptions(frame -> frame.deny())
            .xssProtection(xss -> xss
                .headerValue(XXssProtectionHeaderWriter.HeaderValue.ENABLED_MODE_BLOCK))
            .contentTypeOptions(contentType -> contentType.disable())
            .httpStrictTransportSecurity(hsts -> hsts
                .includeSubDomains(true)
                .maxAgeInSeconds(31536000))
            .referrerPolicy(referrer -> referrer
                .policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.STRICT_ORIGIN_WHEN_CROSS_ORIGIN))
            .contentSecurityPolicy(csp -> csp
                .policyDirectives("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data:; connect-src 'self' http://localhost:* ws://localhost:*"))
            .permissionsPolicy(permissions -> permissions
                .policy("geolocation=(), microphone=(), camera=()"))
        );
    return http.build();
}
```

- [ ] **Step 3: Commit**

```bash
git add src/main/java/com/example/security/infrastructure/config/SecurityHeadersConfig.java
git add src/main/java/com/example/security/infrastructure/config/SecurityConfig.java
git commit -m "feat: Security Headers - CSP, HSTS, X-Frame-Options, XSS Protection"
```

---

## Task 3.6: Security Tests

**Files:**
- Create: `jwt-security-hexagonal/src/test/java/com/example/security/infrastructure/adapter/output/security/LoginAttemptAdapterTest.java`
- Create: `jwt-security-hexagonal/src/test/java/com/example/security/infrastructure/adapter/output/security/RateLimitAdapterTest.java`
- Create: `jwt-security-hexagonal/src/test/java/com/example/security/infrastructure/adapter/output/security/XssValidatorAdapterTest.java`
- Create: `jwt-security-hexagonal/src/test/java/com/example/security/infrastructure/adapter/output/security/SqlInjectionValidatorAdapterTest.java`
- Create: `jwt-security-hexagonal/src/test/java/com/example/security/integration/SecurityHeadersTest.java`

- [ ] **Step 1: Create LoginAttemptAdapterTest.java**

```java
package com.example.security.infrastructure.adapter.output.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import static org.assertj.core.api.Assertions.assertThat;

@DisplayName("LoginAttemptAdapter Tests")
class LoginAttemptAdapterTest {
    private LoginAttemptAdapter adapter;

    @BeforeEach
    void setUp() {
        adapter = new LoginAttemptAdapter();
    }

    @Test
    @DisplayName("Should not block account with less than max attempts")
    void shouldNotBlockWithLessThanMaxAttempts() {
        for (int i = 0; i < 4; i++) {
            adapter.loginFailed("test@example.com");
        }
        assertThat(adapter.isBlocked("test@example.com")).isFalse();
        assertThat(adapter.getAttempts("test@example.com")).isEqualTo(4);
    }

    @Test
    @DisplayName("Should block account after max failed attempts")
    void shouldBlockAfterMaxAttempts() {
        for (int i = 0; i < 5; i++) {
            adapter.loginFailed("test@example.com");
        }
        assertThat(adapter.isBlocked("test@example.com")).isTrue();
    }

    @Test
    @DisplayName("Should reset attempts after successful login")
    void shouldResetAfterSuccess() {
        adapter.loginFailed("test@example.com");
        adapter.loginFailed("test@example.com");
        adapter.loginSucceeded("test@example.com");
        assertThat(adapter.getAttempts("test@example.com")).isEqualTo(0);
        assertThat(adapter.isBlocked("test@example.com")).isFalse();
    }

    @Test
    @DisplayName("Should track attempts independently for different users")
    void shouldTrackIndependently() {
        adapter.loginFailed("user1@example.com");
        adapter.loginFailed("user1@example.com");
        adapter.loginFailed("user2@example.com");
        assertThat(adapter.getAttempts("user1@example.com")).isEqualTo(2);
        assertThat(adapter.getAttempts("user2@example.com")).isEqualTo(1);
    }
}
```

- [ ] **Step 2: Create XssValidatorAdapterTest.java**

```java
package com.example.security.infrastructure.adapter.output.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import static org.assertj.core.api.Assertions.assertThat;

@DisplayName("XssValidatorAdapter Tests")
class XssValidatorAdapterTest {
    private XssValidatorAdapter adapter;

    @BeforeEach
    void setUp() {
        adapter = new XssValidatorAdapter();
    }

    @ParameterizedTest
    @ValueSource(strings = {"<script>alert('XSS')</script>", "javascript:alert('XSS')", "<img src=x onerror=alert('XSS')>"})
    @DisplayName("Should detect XSS attempts")
    void shouldDetectXSS(String maliciousInput) {
        assertThat(adapter.containsXss(maliciousInput)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"normal text", "user@example.com", "John Doe"})
    @DisplayName("Should not flag safe input as XSS")
    void shouldNotFlagSafeInput(String safeInput) {
        assertThat(adapter.containsXss(safeInput)).isFalse();
    }

    @Test
    @DisplayName("Should sanitize dangerous characters")
    void shouldSanitize() {
        String dangerous = "<script>alert('test')</script>";
        String sanitized = adapter.sanitize(dangerous);
        assertThat(sanitized).doesNotContain("<").doesNotContain(">");
    }
}
```

- [ ] **Step 3: Create SqlInjectionValidatorAdapterTest.java**

```java
package com.example.security.infrastructure.adapter.output.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import static org.assertj.core.api.Assertions.assertThat;

@DisplayName("SqlInjectionValidatorAdapter Tests")
class SqlInjectionValidatorAdapterTest {
    private SqlInjectionValidatorAdapter adapter;

    @BeforeEach
    void setUp() {
        adapter = new SqlInjectionValidatorAdapter();
    }

    @ParameterizedTest
    @ValueSource(strings = {"'; DROP TABLE users; --", "1' OR '1'='1", "admin'--", "' UNION SELECT * FROM users--"})
    @DisplayName("Should detect SQL injection attempts")
    void shouldDetectSQLInjection(String maliciousInput) {
        assertThat(adapter.containsSqlInjection(maliciousInput)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"normal text", "user@example.com", "John Doe"})
    @DisplayName("Should not flag safe input as SQL injection")
    void shouldNotFlagSafeInput(String safeInput) {
        assertThat(adapter.containsSqlInjection(safeInput)).isFalse();
    }
}
```

- [ ] **Step 4: Create SecurityHeadersTest.java**

```java
package com.example.security.integration;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@DisplayName("Security Headers Tests")
class SecurityHeadersTest {
    @Autowired
    private MockMvc mockMvc;

    @Test
    @DisplayName("Should include X-Frame-Options header")
    void shouldIncludeXFrameOptions() throws Exception {
        mockMvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Frame-Options", "DENY"));
    }

    @Test
    @DisplayName("Should include X-XSS-Protection header")
    void shouldIncludeXXSSProtection() throws Exception {
        mockMvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-XSS-Protection", "1; mode=block"));
    }

    @Test
    @DisplayName("Should include Content-Security-Policy header")
    void shouldIncludeCSP() throws Exception {
        mockMvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(header().exists("Content-Security-Policy"));
    }
}
```

- [ ] **Step 5: Run tests**

Run: `mvn test`
Expected: All tests pass

- [ ] **Step 6: Commit**

```bash
git add src/test/java/com/example/security/infrastructure/adapter/output/security/
git add src/test/java/com/example/security/integration/SecurityHeadersTest.java
git commit -m "feat: Security features tests - BruteForce, RateLimit, XSS, SQLi, Headers"
```

---
---

# PERSON 4: Observability + Infrastructure + Integration

> **IMPORTANT:** This person integrates all components, adds observability, creates Podman infrastructure, and performs final integration testing.

## Task 4.1: MetricsService

**Files:**
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/output/security/MetricsService.java`

- [ ] **Step 1: Create MetricsService.java**

```java
package com.example.security.infrastructure.adapter.output.security;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import org.springframework.stereotype.Service;
import java.util.concurrent.TimeUnit;

@Service
public class MetricsService {
    private final MeterRegistry meterRegistry;

    private final Counter loginSuccessCounter;
    private final Counter loginFailureCounter;
    private final Counter registrationSuccessCounter;
    private final Counter registrationFailureCounter;
    private final Counter jwtGeneratedCounter;
    private final Counter jwtValidatedCounter;
    private final Counter jwtExpiredCounter;
    private final Counter jwtInvalidCounter;
    private final Counter jwtRevokedCounter;
    private final Counter refreshTokenGeneratedCounter;
    private final Counter refreshTokenUsedCounter;
    private final Counter unauthorizedAccessCounter;
    private final Counter forbiddenAccessCounter;
    private final Counter invalidCredentialsCounter;
    private final Counter accountLockoutCounter;

    private final Timer loginTimer;
    private final Timer registrationTimer;
    private final Timer jwtValidationTimer;

    public MetricsService(MeterRegistry meterRegistry) {
        this.meterRegistry = meterRegistry;

        this.loginSuccessCounter = Counter.builder("auth.login.success")
                .description("Total de logins exitosos").tag("type", "authentication")
                .register(meterRegistry);
        this.loginFailureCounter = Counter.builder("auth.login.failure")
                .description("Total de logins fallidos").tag("type", "authentication")
                .register(meterRegistry);
        this.registrationSuccessCounter = Counter.builder("auth.registration.success")
                .description("Total de registros exitosos").tag("type", "authentication")
                .register(meterRegistry);
        this.registrationFailureCounter = Counter.builder("auth.registration.failure")
                .description("Total de registros fallidos").tag("type", "authentication")
                .register(meterRegistry);

        this.jwtGeneratedCounter = Counter.builder("jwt.token.generated")
                .description("Total de tokens JWT generados").tag("type", "jwt")
                .register(meterRegistry);
        this.jwtValidatedCounter = Counter.builder("jwt.token.validated")
                .description("Total de tokens JWT validados").tag("type", "jwt")
                .register(meterRegistry);
        this.jwtExpiredCounter = Counter.builder("jwt.token.expired")
                .description("Total de tokens JWT expirados").tag("type", "jwt")
                .register(meterRegistry);
        this.jwtInvalidCounter = Counter.builder("jwt.token.invalid")
                .description("Total de tokens JWT inválidos").tag("type", "jwt")
                .register(meterRegistry);
        this.jwtRevokedCounter = Counter.builder("jwt.token.revoked")
                .description("Total de tokens JWT revocados").tag("type", "jwt")
                .register(meterRegistry);
        this.refreshTokenGeneratedCounter = Counter.builder("jwt.refresh_token.generated")
                .description("Total de refresh tokens generados").tag("type", "jwt")
                .register(meterRegistry);
        this.refreshTokenUsedCounter = Counter.builder("jwt.refresh_token.used")
                .description("Total de refresh tokens utilizados").tag("type", "jwt")
                .register(meterRegistry);

        this.unauthorizedAccessCounter = Counter.builder("security.access.unauthorized")
                .description("Total de accesos no autorizados").tag("type", "security")
                .register(meterRegistry);
        this.forbiddenAccessCounter = Counter.builder("security.access.forbidden")
                .description("Total de accesos prohibidos").tag("type", "security")
                .register(meterRegistry);
        this.invalidCredentialsCounter = Counter.builder("security.credentials.invalid")
                .description("Total de credenciales inválidas").tag("type", "security")
                .register(meterRegistry);
        this.accountLockoutCounter = Counter.builder("security.account.lockout")
                .description("Total de cuentas bloqueadas").tag("type", "security")
                .register(meterRegistry);

        this.loginTimer = Timer.builder("auth.login.duration")
                .description("Duración de operaciones de login").tag("type", "authentication")
                .register(meterRegistry);
        this.registrationTimer = Timer.builder("auth.registration.duration")
                .description("Duración de operaciones de registro").tag("type", "authentication")
                .register(meterRegistry);
        this.jwtValidationTimer = Timer.builder("jwt.validation.duration")
                .description("Duración de validación de tokens JWT").tag("type", "jwt")
                .register(meterRegistry);
    }

    public void incrementLoginSuccess() { loginSuccessCounter.increment(); }
    public void incrementLoginFailure() { loginFailureCounter.increment(); }
    public void incrementRegistrationSuccess() { registrationSuccessCounter.increment(); }
    public void incrementRegistrationFailure() { registrationFailureCounter.increment(); }
    public void incrementJwtGenerated() { jwtGeneratedCounter.increment(); }
    public void incrementJwtValidated() { jwtValidatedCounter.increment(); }
    public void incrementJwtExpired() { jwtExpiredCounter.increment(); }
    public void incrementJwtInvalid() { jwtInvalidCounter.increment(); }
    public void incrementJwtRevoked() { jwtRevokedCounter.increment(); }
    public void incrementRefreshTokenGenerated() { refreshTokenGeneratedCounter.increment(); }
    public void incrementRefreshTokenUsed() { refreshTokenUsedCounter.increment(); }
    public void incrementUnauthorizedAccess() { unauthorizedAccessCounter.increment(); }
    public void incrementForbiddenAccess() { forbiddenAccessCounter.increment(); }
    public void incrementInvalidCredentials() { invalidCredentialsCounter.increment(); }
    public void incrementAccountLockout() { accountLockoutCounter.increment(); }

    public Timer.Sample startTimer() { return Timer.start(meterRegistry); }
    public <T> T recordLoginDuration(Timer.Sample sample, T result) { sample.stop(loginTimer); return result; }
    public <T> T recordRegistrationDuration(Timer.Sample sample, T result) { sample.stop(registrationTimer); return result; }
    public void recordJwtValidationDuration(long durationMs) { jwtValidationTimer.record(durationMs, TimeUnit.MILLISECONDS); }
}
```

- [ ] **Step 2: Commit**

```bash
git add src/main/java/com/example/security/infrastructure/adapter/output/security/MetricsService.java
git commit -m "feat: MetricsService with custom business metrics"
```

---

## Task 4.2: Tracing Configuration

**Files:**
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/config/TracingConfig.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/config/TracingCustomizer.java`
- Create: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/input/filter/TraceIdFilter.java`

- [ ] **Step 1: Create TracingConfig.java**

```java
package com.example.security.infrastructure.config;

import io.micrometer.observation.ObservationRegistry;
import io.micrometer.observation.aop.ObservedAspect;
import io.micrometer.tracing.Tracer;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
@ConditionalOnProperty(value = "tracing.enabled", havingValue = "true", matchIfMissing = true)
public class TracingConfig {
    @Bean
    public ObservedAspect observedAspect(ObservationRegistry observationRegistry) {
        return new ObservedAspect(observationRegistry);
    }

    @Bean
    public TracingCustomizer tracingCustomizer(Tracer tracer) {
        return new TracingCustomizer(tracer);
    }
}
```

- [ ] **Step 2: Create TracingCustomizer.java**

```java
package com.example.security.infrastructure.config;

import io.micrometer.tracing.Span;
import io.micrometer.tracing.Tracer;
import lombok.RequiredArgsConstructor;

@RequiredArgsConstructor
public class TracingCustomizer {
    private final Tracer tracer;

    public void addTag(String key, String value) {
        Span currentSpan = tracer.currentSpan();
        if (currentSpan != null) currentSpan.tag(key, value);
    }

    public void addEvent(String eventName) {
        Span currentSpan = tracer.currentSpan();
        if (currentSpan != null) currentSpan.event(eventName);
    }

    public String getCurrentTraceId() {
        Span currentSpan = tracer.currentSpan();
        if (currentSpan != null && currentSpan.context() != null) {
            return currentSpan.context().traceId();
        }
        return null;
    }

    public String getCurrentSpanId() {
        Span currentSpan = tracer.currentSpan();
        if (currentSpan != null && currentSpan.context() != null) {
            return currentSpan.context().spanId();
        }
        return null;
    }
}
```

- [ ] **Step 3: Create TraceIdFilter.java**

```java
package com.example.security.infrastructure.adapter.input.filter;

import io.micrometer.tracing.Span;
import io.micrometer.tracing.Tracer;
import jakarta.servlet.*;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.slf4j.MDC;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import java.io.IOException;

@Component
@Order(1)
@RequiredArgsConstructor
public class TraceIdFilter implements Filter {
    private static final String TRACE_ID_HEADER = "X-Trace-Id";
    private static final String SPAN_ID_HEADER = "X-Span-Id";
    private final Tracer tracer;

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest httpRequest = (HttpServletRequest) request;
        HttpServletResponse httpResponse = (HttpServletResponse) response;

        String requestPath = httpRequest.getRequestURI();
        if (requestPath.startsWith("/actuator")) {
            chain.doFilter(request, response);
            return;
        }

        Span currentSpan = tracer.currentSpan();
        if (currentSpan != null && currentSpan.context() != null) {
            String traceId = currentSpan.context().traceId();
            String spanId = currentSpan.context().spanId();
            MDC.put("traceId", traceId);
            MDC.put("spanId", spanId);
            httpResponse.setHeader(TRACE_ID_HEADER, traceId);
            httpResponse.setHeader(SPAN_ID_HEADER, spanId);
            currentSpan.tag("http.method", httpRequest.getMethod());
            currentSpan.tag("http.path", requestPath);
        }

        try {
            chain.doFilter(request, response);
        } finally {
            MDC.remove("traceId");
            MDC.remove("spanId");
        }
    }
}
```

- [ ] **Step 4: Commit**

```bash
git add src/main/java/com/example/security/infrastructure/config/TracingConfig.java
git add src/main/java/com/example/security/infrastructure/config/TracingCustomizer.java
git add src/main/java/com/example/security/infrastructure/adapter/input/filter/TraceIdFilter.java
git commit -m "feat: Tracing configuration with OpenTelemetry and TraceIdFilter"
```

---

## Task 4.3: Logback Configuration

**Files:**
- Create: `jwt-security-hexagonal/src/main/resources/logback-spring.xml`

- [ ] **Step 1: Create logback-spring.xml**

```xml
<?xml version="1.0" encoding="UTF-8"?>
<configuration>
    <include resource="org/springframework/boot/logging/logback/defaults.xml"/>

    <!-- Console Appender for development -->
    <appender name="CONSOLE" class="ch.qos.logback.core.ConsoleAppender">
        <encoder>
            <pattern>%d{yyyy-MM-dd HH:mm:ss.SSS} [%thread] [%X{traceId:-}] %-5level %logger{36} - %msg%n</pattern>
        </encoder>
    </appender>

    <!-- JSON Appender for Logstash -->
    <appender name="LOGSTASH" class="net.logstash.logback.appender.LogstashTcpSocketAppender">
        <destination>localhost:5000</destination>
        <encoder class="net.logstash.logback.encoder.LogstashEncoder">
            <includeMdcKeyName>traceId</includeMdcKeyName>
            <includeMdcKeyName>spanId</includeMdcKeyName>
            <customFields>{"application":"jwt-security-hexagonal"}</customFields>
        </encoder>
    </appender>

    <!-- Root Logger -->
    <root level="INFO">
        <appender-ref ref="CONSOLE"/>
        <appender-ref ref="LOGSTASH"/>
    </root>

    <!-- Application specific logging -->
    <logger name="com.example.security" level="DEBUG"/>
</configuration>
```

- [ ] **Step 2: Update pom.xml dependencies**

```xml
<!-- Add to pom.xml dependencies -->
<!-- Logstash Logback Encoder -->
<dependency>
    <groupId>net.logstash.logback</groupId>
    <artifactId>logstash-logback-encoder</artifactId>
    <version>8.0</version>
</dependency>

<!-- Spring Boot Actuator -->
<dependency>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-actuator</artifactId>
</dependency>

<!-- Micrometer Prometheus -->
<dependency>
    <groupId>io.micrometer</groupId>
    <artifactId>micrometer-registry-prometheus</artifactId>
</dependency>

<!-- Micrometer Tracing -->
<dependency>
    <groupId>io.micrometer</groupId>
    <artifactId>micrometer-tracing-bridge-otel</artifactId>
</dependency>

<!-- OpenTelemetry -->
<dependency>
    <groupId>io.opentelemetry</groupId>
    <artifactId>opentelemetry-exporter-otlp</artifactId>
</dependency>
<dependency>
    <groupId>io.opentelemetry</groupId>
    <artifactId>opentelemetry-sdk-extension-autoconfigure</artifactId>
</dependency>

<!-- Spring AOP -->
<dependency>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-aop</artifactId>
</dependency>
```

- [ ] **Step 3: Update application.yml**

```yaml
# Add to application.yml
management:
  endpoints:
    web:
      exposure:
        include: "*"
      base-path: /actuator
    enabled-by-default: true
  endpoint:
    health:
      show-details: always
      enabled: true
    prometheus:
      enabled: true
    metrics:
      enabled: true
  metrics:
    export:
      prometheus:
        enabled: true
    enable:
      jvm: true
      process: true
      system: true
  tracing:
    enabled: true
    sampling:
      probability: 1.0
  otlp:
    tracing:
      endpoint: http://localhost:4318/v1/traces

tracing:
  enabled: true

otel:
  service:
    name: jwt-security-hexagonal
  exporter:
    otlp:
      endpoint: http://localhost:4318
      protocol: http/protobuf
```

- [ ] **Step 4: Commit**

```bash
git add src/main/resources/logback-spring.xml
git add pom.xml
git add src/main/resources/application.yml
git commit -m "feat: Logback JSON configuration and observability dependencies"
```

---

## Task 4.4: Podman Compose Infrastructure

**Files:**
- Create: `jwt-security-hexagonal/podman-compose.yml`
- Create: `jwt-security-hexagonal/prometheus.yml`
- Create: `jwt-security-hexagonal/prometheus/alert_rules.yml`
- Create: `jwt-security-hexagonal/logstash/config/logstash.yml`
- Create: `jwt-security-hexagonal/logstash/pipeline/logstash.conf`
- Create: `jwt-security-hexagonal/alertmanager/alertmanager.yml`

- [ ] **Step 1: Create podman-compose.yml**

```yaml
version: '3.8'
services:
  # Elasticsearch - Log Storage
  elasticsearch:
    image: docker.elastic.co/elasticsearch/elasticsearch:8.11.0
    container_name: elasticsearch
    environment:
      - discovery.type=single-node
      - xpack.security.enabled=false
      - "ES_JAVA_OPTS=-Xms512m -Xmx512m"
    ports:
      - "9200:9200"
      - "9300:9300"
    volumes:
      - elasticsearch-data:/usr/share/elasticsearch/data
    networks:
      - observability
    healthcheck:
      test: ["CMD-SHELL", "curl -f http://localhost:9200/_cluster/health || exit 1"]
      interval: 30s
      timeout: 10s
      retries: 5

  # Logstash - Log Processing
  logstash:
    image: docker.elastic.co/logstash/logstash:8.11.0
    container_name: logstash
    volumes:
      - ./logstash/pipeline:/usr/share/logstash/pipeline
      - ./logstash/config/logstash.yml:/usr/share/logstash/config/logstash.yml
    ports:
      - "5000:5000/tcp"
      - "9600:9600"
    environment:
      - "LS_JAVA_OPTS=-Xms256m -Xmx256m"
    networks:
      - observability
    depends_on:
      elasticsearch:
        condition: service_healthy

  # Kibana - Log Visualization
  kibana:
    image: docker.elastic.co/kibana/kibana:8.11.0
    container_name: kibana
    ports:
      - "5601:5601"
    environment:
      - ELASTICSEARCH_HOSTS=http://elasticsearch:9200
    networks:
      - observability
    depends_on:
      elasticsearch:
        condition: service_healthy

  # Prometheus - Metrics Collection
  prometheus:
    image: prom/prometheus:latest
    container_name: prometheus
    ports:
      - "9090:9090"
    volumes:
      - ./prometheus.yml:/etc/prometheus/prometheus.yml
      - ./prometheus/alert_rules.yml:/etc/prometheus/alert_rules.yml
      - prometheus-data:/prometheus
    command:
      - '--config.file=/etc/prometheus/prometheus.yml'
      - '--storage.tsdb.path=/prometheus'
      - '--web.enable-lifecycle'
    networks:
      - observability
    depends_on:
      - alertmanager
    restart: unless-stopped

  # Grafana - Metrics Visualization
  grafana:
    image: grafana/grafana:latest
    container_name: grafana
    ports:
      - "3000:3000"
    environment:
      - GF_SECURITY_ADMIN_USER=admin
      - GF_SECURITY_ADMIN_PASSWORD=admin
      - GF_USERS_ALLOW_SIGN_UP=false
    volumes:
      - grafana-data:/var/lib/grafana
    networks:
      - observability
    depends_on:
      - prometheus
    restart: unless-stopped

  # Jaeger - Distributed Tracing
  jaeger:
    image: jaegertracing/all-in-one:latest
    container_name: jaeger
    ports:
      - "16686:16686"
      - "4317:4317"
      - "4318:4318"
    environment:
      - COLLECTOR_OTLP_ENABLED=true
      - LOG_LEVEL=debug
    networks:
      - observability
    restart: unless-stopped

  # Alertmanager - Alert Management
  alertmanager:
    image: prom/alertmanager:latest
    container_name: alertmanager
    ports:
      - "9093:9093"
    volumes:
      - ./alertmanager/alertmanager.yml:/etc/alertmanager/alertmanager.yml
      - alertmanager-data:/alertmanager
    command:
      - '--config.file=/etc/alertmanager/alertmanager.yml'
      - '--storage.path=/alertmanager'
    networks:
      - observability
    restart: unless-stopped

volumes:
  elasticsearch-data:
    driver: local
  prometheus-data:
    driver: local
  grafana-data:
    driver: local
  alertmanager-data:
    driver: local

networks:
  observability:
    name: observability
    driver: bridge
```

- [ ] **Step 2: Create prometheus.yml**

```yaml
global:
  scrape_interval: 15s
  evaluation_interval: 15s
  external_labels:
    cluster: 'spring-security-cluster'
    environment: 'development'

alerting:
  alertmanagers:
    - static_configs:
        - targets:
            - 'alertmanager:9093'

rule_files:
  - '/etc/prometheus/alert_rules.yml'

scrape_configs:
  - job_name: 'spring-boot-app'
    metrics_path: '/actuator/prometheus'
    scrape_interval: 10s
    static_configs:
      - targets: ['host.docker.internal:9100']
        labels:
          application: 'jwt-security-hexagonal'
          environment: 'dev'

  - job_name: 'prometheus'
    static_configs:
      - targets: ['localhost:9090']

  - job_name: 'alertmanager'
    static_configs:
      - targets: ['alertmanager:9093']
```

- [ ] **Step 3: Create alert_rules.yml**

```yaml
groups:
  - name: security_alerts
    interval: 30s
    rules:
      - alert: HighLoginFailureRate
        expr: rate(auth_login_failure_total[1m]) * 60 > 5
        for: 1m
        labels:
          severity: critical
          category: security
        annotations:
          summary: "High rate of login failures detected"
          description: "More than 5 login failures per minute. Possible brute force attack."

      - alert: HighInvalidTokenRate
        expr: rate(jwt_token_invalid_total[1m]) * 60 > 10
        for: 1m
        labels:
          severity: warning
          category: security
        annotations:
          summary: "High rate of invalid JWT tokens"

      - alert: HighHTTPErrorRate
        expr: |
          (
            sum(rate(http_server_requests_seconds_count{status=~"5.."}[5m]))
            /
            sum(rate(http_server_requests_seconds_count[5m]))
          ) > 0.05
        for: 2m
        labels:
          severity: critical
          category: application
        annotations:
          summary: "High HTTP 5xx error rate"
```

- [ ] **Step 4: Create Logstash configs**

```yaml
# logstash/config/logstash.yml
http.host: "0.0.0.0"
xpack.monitoring.elasticsearch.hosts: ["http://elasticsearch:9200"]
```

```
# logstash/pipeline/logstash.conf
input {
  tcp {
    port => 5000
    codec => json_lines
  }
}

filter {
  if [traceId] {
    mutate {
      add_field => { "trace_id" => "%{traceId}" }
    }
  }
  mutate {
    remove_field => ["@version"]
  }
}

output {
  elasticsearch {
    hosts => ["http://elasticsearch:9200"]
    index => "spring-boot-logs-%{+YYYY.MM.dd}"
  }
  stdout {
    codec => rubydebug
  }
}
```

- [ ] **Step 5: Create alertmanager.yml**

```yaml
global:
  resolve_timeout: 5m

route:
  receiver: 'webhook-receiver'
  group_wait: 10s
  group_interval: 10s
  repeat_interval: 5m
  group_by: ['alertname', 'cluster', 'severity']

receivers:
  - name: 'webhook-receiver'
    webhook_configs:
      - url: 'https://webhook.site/YOUR-WEBHOOK-ID'
        send_resolved: true
```

- [ ] **Step 6: Commit**

```bash
git add podman-compose.yml
git add prometheus.yml
git add prometheus/
git add logstash/
git add alertmanager/
git commit -m "feat: Podman infrastructure - ELK, Prometheus, Grafana, Jaeger, Alertmanager"
```

---

## Task 4.5: Global Exception Handler Update

**Files:**
- Modify: `jwt-security-hexagonal/src/main/java/com/example/security/infrastructure/adapter/input/rest/GlobalExceptionHandler.java`

- [ ] **Step 1: Update GlobalExceptionHandler.java**

```java
package com.example.security.infrastructure.adapter.input.rest;

import com.example.security.domain.exception.*;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.Map;

@RestControllerAdvice
public class GlobalExceptionHandler {
    @ExceptionHandler(UserAlreadyExistsException.class)
    public ResponseEntity<Map<String, Object>> handleUserAlreadyExists(UserAlreadyExistsException ex) {
        return ResponseEntity.status(HttpStatus.CONFLICT)
            .body(Map.of("error", ex.getMessage(), "timestamp", LocalDateTime.now().toString()));
    }

    @ExceptionHandler(InvalidRoleException.class)
    public ResponseEntity<Map<String, Object>> handleInvalidRole(InvalidRoleException ex) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
            .body(Map.of("error", ex.getMessage(), "timestamp", LocalDateTime.now().toString()));
    }

    @ExceptionHandler(InvalidCredentialsException.class)
    public ResponseEntity<Map<String, Object>> handleInvalidCredentials(InvalidCredentialsException ex) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
            .body(Map.of("error", ex.getMessage(), "timestamp", LocalDateTime.now().toString()));
    }

    @ExceptionHandler(InvalidTokenException.class)
    public ResponseEntity<Map<String, Object>> handleInvalidToken(InvalidTokenException ex) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
            .body(Map.of("error", ex.getMessage(), "timestamp", LocalDateTime.now().toString()));
    }

    @ExceptionHandler(AccountLockedException.class)
    public ResponseEntity<Map<String, Object>> handleAccountLocked(AccountLockedException ex) {
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
            .body(Map.of("error", "Account temporarily locked",
                "message", ex.getMessage(),
                "timestamp", LocalDateTime.now().toString()));
    }

    @ExceptionHandler(RateLimitExceededException.class)
    public ResponseEntity<Map<String, Object>> handleRateLimit(RateLimitExceededException ex) {
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
            .body(Map.of("error", ex.getMessage(), "timestamp", LocalDateTime.now().toString()));
    }

    @ExceptionHandler(XssDetectedException.class)
    public ResponseEntity<Map<String, Object>> handleXss(XssDetectedException ex) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
            .body(Map.of("error", "Invalid input detected",
                "field", ex.getField(),
                "timestamp", LocalDateTime.now().toString()));
    }

    @ExceptionHandler(SqlInjectionDetectedException.class)
    public ResponseEntity<Map<String, Object>> handleSqlInjection(SqlInjectionDetectedException ex) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
            .body(Map.of("error", "Invalid input format detected",
                "timestamp", LocalDateTime.now().toString()));
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, Object>> handleIllegalArgument(IllegalArgumentException ex) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
            .body(Map.of("error", ex.getMessage(), "timestamp", LocalDateTime.now().toString()));
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<Map<String, Object>> handleValidation(MethodArgumentNotValidException ex) {
        Map<String, String> errors = new HashMap<>();
        ex.getBindingResult().getFieldErrors()
            .forEach(e -> errors.put(e.getField(), e.getDefaultMessage()));
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
            .body(Map.of("errors", errors, "timestamp", LocalDateTime.now().toString()));
    }
}
```

- [ ] **Step 2: Commit**

```bash
git add src/main/java/com/example/security/infrastructure/adapter/input/rest/GlobalExceptionHandler.java
git commit -m "feat: Global Exception Handler for all security exceptions"
```

---

## Task 4.6: Final Integration Tests

**Files:**
- Create: `jwt-security-hexagonal/src/test/java/com/example/security/integration/FullFlowIntegrationTest.java`
- Create: `jwt-security-hexagonal/src/test/resources/application-integration.yml`

- [ ] **Step 1: Create FullFlowIntegrationTest.java**

```java
package com.example.security.integration;

import com.example.security.application.dto.RegisterCommand;
import com.example.security.application.usecase.RegisterUserUseCase;
import com.example.security.infrastructure.adapter.output.persistence.TokenJpaRepository;
import com.example.security.infrastructure.adapter.output.persistence.UserJpaRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@DisplayName("Full Flow Integration Tests")
class FullFlowIntegrationTest {
    @Autowired private MockMvc mockMvc;
    @Autowired private UserJpaRepository userRepository;
    @Autowired private TokenJpaRepository tokenRepository;

    @BeforeEach
    void setUp() {
        tokenRepository.deleteAll();
        userRepository.deleteAll();
    }

    @Test
    @DisplayName("Should complete full auth flow: register -> login -> access -> logout")
    void shouldCompleteFullFlow() throws Exception {
        // 1. Register
        mockMvc.perform(post("/api/v1/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"name\":\"Test User\",\"email\":\"test@example.com\",\"password\":\"password123\",\"role\":\"CUSTOMER\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.access_token").isNotEmpty());

        // 2. Login
        String loginResponse = mockMvc.perform(post("/api/v1/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"test@example.com\",\"password\":\"password123\"}"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        String accessToken = com.fasterxml.jackson.databind.JsonNode.class
            .cast(new com.fasterxml.jackson.databind.ObjectMapper().readTree(loginResponse))
            .get("access_token").asText();

        // 3. Access protected endpoint
        mockMvc.perform(get("/api/v1/protected/me")
                .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authenticated").value(true));

        // 4. Logout
        mockMvc.perform(post("/api/v1/auth/logout")
                .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk());

        // 5. Verify token is revoked
        mockMvc.perform(get("/api/v1/protected/me")
                .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("Should return 401 for unauthenticated access")
    void shouldReturn401ForUnauthenticated() throws Exception {
        mockMvc.perform(get("/api/v1/protected/me"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    @DisplayName("Should return 403 for insufficient permissions")
    void shouldReturn403ForInsufficientPermissions() throws Exception {
        mockMvc.perform(post("/api/v1/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"name\":\"Customer\",\"email\":\"customer@example.com\",\"password\":\"password123\",\"role\":\"CUSTOMER\"}"));

        String loginResponse = mockMvc.perform(post("/api/v1/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"email\":\"customer@example.com\",\"password\":\"password123\"}"))
                .andReturn().getResponse().getContentAsString();

        String customerToken = com.fasterxml.jackson.databind.JsonNode.class
            .cast(new com.fasterxml.jackson.databind.ObjectMapper().readTree(loginResponse))
            .get("access_token").asText();

        mockMvc.perform(post("/api/v1/accounts")
                .header("Authorization", "Bearer " + customerToken)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"name\":\"Account\",\"initialBalance\":1000}"))
                .andExpect(status().isForbidden());
    }
}
```

- [ ] **Step 2: Create application-integration.yml**

```yaml
spring:
  datasource:
    url: jdbc:h2:mem:integrationdb;DB_CLOSE_DELAY=-1
  jpa:
    hibernate:
      ddl-auto: create-drop
application:
  security:
    jwt:
      secret-key: aW50ZWdyYXRpb24tdGVzdC1zZWNyZXQta2V5LWZvci1qd3QtdmFsaWRhdGlvbg==
      expiration: 3600000
      refresh-token:
        expiration: 604800000
management:
  tracing:
    enabled: false
```

- [ ] **Step 3: Run all tests**

Run: `mvn clean test`
Expected: All tests pass

- [ ] **Step 4: Commit**

```bash
git add src/test/java/com/example/security/integration/FullFlowIntegrationTest.java
git add src/test/resources/application-integration.yml
git commit -m "feat: Full integration tests covering all flows"
```

---

## Task 4.7: README Documentation

**Files:**
- Create: `jwt-security-hexagonal/README.md`

- [ ] **Step 1: Create README.md**

```markdown
# JWT Security Hexagonal - OWASP Top 10

Proyecto de seguridad JWT con Arquitectura Hexagonal que implementa protecciones OWASP Top 10.

## Arquitectura

```
com.example.security/
├── domain/           # Entidades, puertos, excepciones
│   ├── model/        # Email, Password, Role, User, Token
│   ├── exception/    # Excepciones de dominio
│   └── port/         # Interfaces (input/output)
├── application/      # Casos de uso, DTOs
│   ├── dto/          # Commands, Results
│   └── usecase/      # Register, Login, Refresh, Logout
└── infrastructure/   # Adaptadores, configuración
    ├── adapter/
    │   ├── input/    # REST controllers, filters
    │   └── output/   # JPA adapters, security adapters
    └── config/       # Security, Beans, Tracing
```

## Stack

- Java 21 + Spring Boot 3.3.4
- Spring Security + JWT (jjwt 0.12.3)
- H2 Database (dev) / PostgreSQL (prod)
- Podman (infraestructura)
- Prometheus + Grafana (métricas)
- Jaeger (tracing)
- ELK Stack (logs)

## Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| POST | /api/v1/auth/register | No | Registrar usuario |
| POST | /api/v1/auth/login | No | Login |
| POST | /api/v1/auth/refresh | Bearer Token | Renovar token |
| POST | /api/v1/auth/logout | Bearer Token | Cerrar sesión |
| GET | /api/v1/protected/me | Bearer Token | Info usuario autenticado |
| GET | /api/v1/accounts | Bearer Token | Listar cuentas (accounts:read) |
| POST | /api/v1/accounts | Bearer Token | Crear cuenta (accounts:write) |
| POST | /api/v1/accounts/{id}/transfer | Bearer Token | Transferir (transfers:create) |
| POST | /api/v1/accounts/{id}/beneficiaries | Bearer Token | Beneficiarios (beneficiaries:manage) |

## Seguridad OWASP

- **Rate Limiting:** 20 logins/min, 5 registros/hora
- **Brute Force:** Bloqueo después de 5 intentos (15 min)
- **XSS Protection:** Detección y sanitización de inputs
- **SQL Injection:** Validación de patrones peligrosos
- **Security Headers:** CSP, HSTS, X-Frame-Options, XSS-Protection

## Ejecutar

```bash
# Iniciar infraestructura
podman-compose up -d

# Ejecutar aplicación
mvn spring-boot:run

# Ejecutar tests
mvn clean test
```

## URLs de Servicios

| Servicio | URL |
|----------|-----|
| App | http://localhost:9100 |
| H2 Console | http://localhost:9100/h2-console |
| Prometheus | http://localhost:9090 |
| Grafana | http://localhost:3000 |
| Jaeger | http://localhost:16686 |
| Kibana | http://localhost:5601 |
```

- [ ] **Step 2: Final commit**

```bash
git add README.md
git commit -m "docs: README with architecture, endpoints, and setup instructions"
```

---
---

# FINAL INTEGRATION (Person 4)

## Task 4.8: Merge and Verify

- [ ] **Step 1: Verify all components compile together**

Run: `mvn clean compile`
Expected: BUILD SUCCESS

- [ ] **Step 2: Run all tests**

Run: `mvn clean test`
Expected: All tests pass

- [ ] **Step 3: Verify application starts**

Run: `mvn spring-boot:run`
Expected: Application starts on port 9100

- [ ] **Step 4: Verify infrastructure starts**

Run: `podman-compose up -d`
Expected: All services start (ELK, Prometheus, Grafana, Jaeger)

- [ ] **Step 5: Final commit**

```bash
git add .
git commit -m "chore: final integration and verification"
```

---

**END OF PLAN**

> **Instructions for each AI participant:**
> 1. Read only YOUR section (Person 1, 2, 3, or 4)
> 2. Follow the tasks in order within your section
> 3. Each task has exact file paths and code
> 4. Run the verification steps after each task
> 5. Commit after each task
> 6. Person 4 merges everything at the end

