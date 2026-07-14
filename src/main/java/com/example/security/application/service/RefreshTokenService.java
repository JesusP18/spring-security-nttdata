package com.example.security.application.service;

import com.example.security.adapter.in.web.dto.AuthResponse;
import com.example.security.adapter.out.security.JwtTokenProvider;
import com.example.security.domain.model.Role;
import com.example.security.domain.model.Usuario;
import com.example.security.domain.port.input.RefreshTokenUseCase;
import com.example.security.domain.port.output.UsuarioRepositoryPort;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.UnsupportedJwtException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.Set;
import java.util.stream.Collectors;

@Slf4j
@Service
@RequiredArgsConstructor
public class RefreshTokenService implements RefreshTokenUseCase {

    private final JwtTokenProvider jwtTokenProvider;
    private final UsuarioRepositoryPort usuarioRepository;

    @Override
    @Transactional
    public AuthResponse refreshToken(String refreshToken) {
        log.info("Attempting to refresh token");

        try {
            if (!jwtTokenProvider.validateToken(refreshToken)) {
                throw new RuntimeException("Invalid refresh token");
            }

            String username = jwtTokenProvider.getUsernameFromToken(refreshToken);
            Usuario usuario = usuarioRepository.findByUsername(username)
                    .orElseThrow(() -> new RuntimeException("User not found: " + username));

            String newAccessToken = jwtTokenProvider.generateToken(usuario);
            String newRefreshToken = jwtTokenProvider.generateRefreshToken(usuario);

            log.info("Token refreshed successfully for user: {}", username);

            return AuthResponse.builder()
                    .token(newAccessToken)
                    .refreshToken(newRefreshToken)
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

        } catch (ExpiredJwtException ex) {
            log.error("Refresh token expired: {}", ex.getMessage());
            throw new RuntimeException("Refresh token has expired");
        } catch (MalformedJwtException ex) {
            log.error("Malformed refresh token: {}", ex.getMessage());
            throw new RuntimeException("Invalid refresh token format");
        } catch (UnsupportedJwtException ex) {
            log.error("Unsupported refresh token: {}", ex.getMessage());
            throw new RuntimeException("Unsupported refresh token");
        } catch (IllegalArgumentException ex) {
            log.error("Invalid refresh token claims: {}", ex.getMessage());
            throw new RuntimeException("Invalid refresh token");
        }
    }
}
