package com.example.security.application.service;

import com.example.security.adapter.in.web.dto.AuthResponse;
import com.example.security.adapter.in.web.dto.LoginRequest;
import com.example.security.adapter.out.security.JwtTokenProvider;
import com.example.security.config.BruteForceProtection;
import com.example.security.domain.model.Role;
import com.example.security.domain.model.Usuario;
import com.example.security.domain.port.input.LoginUseCase;
import com.example.security.domain.port.output.UsuarioRepositoryPort;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.Set;
import java.util.stream.Collectors;

@Slf4j
@Service
@RequiredArgsConstructor
public class LoginService implements LoginUseCase {

    private final AuthenticationManager authenticationManager;
    private final UsuarioRepositoryPort usuarioRepository;
    private final JwtTokenProvider jwtTokenProvider;
    private final BruteForceProtection bruteForceProtection;

    @Override
    @Transactional
    public AuthResponse login(LoginRequest request) {
        log.info("Attempting to login user: {}", request.getUsername());

        // Check if user is blocked due to brute force
        if (bruteForceProtection.isBlocked(request.getUsername())) {
            long remainingTime = bruteForceProtection.getRemainingLockTime(request.getUsername());
            throw new RuntimeException("Account is locked due to too many failed attempts. " +
                    "Try again in " + remainingTime + " seconds");
        }

        try {
            Authentication authentication = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(
                            request.getUsername(),
                            request.getPassword()
                    )
            );

            SecurityContextHolder.getContext().setAuthentication(authentication);

            Usuario usuario = usuarioRepository.findByUsername(request.getUsername())
                    .orElseThrow(() -> new RuntimeException("User not found: " + request.getUsername()));

            String token = jwtTokenProvider.generateToken(authentication);
            String refreshToken = jwtTokenProvider.generateRefreshToken(usuario);

            // Reset failed attempts on successful login
            bruteForceProtection.resetFailedAttempts(request.getUsername());

            log.info("User logged in successfully: {}", request.getUsername());

            return AuthResponse.builder()
                    .token(token)
                    .refreshToken(refreshToken)
                    .tokenType("Bearer")
                    .expiresIn(jwtTokenProvider.getJwtExpiration() / 1000)
                    .username(usuario.getUsername())
                    .email(usuario.getEmail())
                    .roles(usuario.getRoles().stream()
                            .map(Role::name)
                            .collect(Collectors.toSet()))
                    .issuedAt(LocalDateTime.now())
                    .expiresAt(LocalDateTime.now().plusSeconds(jwtTokenProvider.getJwtExpiration() / 1000))
                    .build();

        } catch (BadCredentialsException e) {
            // Record failed attempt
            bruteForceProtection.recordFailedAttempt(request.getUsername());
            throw e;
        }
    }
}
