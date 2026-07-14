package com.example.security.application.service;

import com.example.security.adapter.in.web.dto.AuthResponse;
import com.example.security.adapter.in.web.dto.RegisterRequest;
import com.example.security.adapter.out.security.JwtTokenProvider;
import com.example.security.domain.model.Role;
import com.example.security.domain.model.Usuario;
import com.example.security.domain.port.input.RegisterUseCase;
import com.example.security.domain.port.output.UsuarioRepositoryPort;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.Set;
import java.util.stream.Collectors;

@Slf4j
@Service
@RequiredArgsConstructor
public class RegistrationService implements RegisterUseCase {

    private final UsuarioRepositoryPort usuarioRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtTokenProvider jwtTokenProvider;

    @Override
    @Transactional
    public AuthResponse register(RegisterRequest request) {
        log.info("Attempting to register user: {}", request.getUsername());

        if (usuarioRepository.existsByUsername(request.getUsername())) {
            throw new RuntimeException("Username already exists: " + request.getUsername());
        }

        if (usuarioRepository.existsByEmail(request.getEmail())) {
            throw new RuntimeException("Email already exists: " + request.getEmail());
        }

        Usuario usuario = Usuario.builder()
                .username(request.getUsername())
                .email(request.getEmail())
                .password(passwordEncoder.encode(request.getPassword()))
                .fullName(request.getFullName())
                .roles(Set.of(Role.ROLE_USER))
                .accountNonLocked(true)
                .failedAttempts(0)
                .createdAt(LocalDateTime.now())
                .updatedAt(LocalDateTime.now())
                .build();

        Usuario savedUsuario = usuarioRepository.save(usuario);
        log.info("User registered successfully: {}", savedUsuario.getUsername());

        String token = jwtTokenProvider.generateToken(savedUsuario);
        String refreshToken = jwtTokenProvider.generateRefreshToken(savedUsuario);

        return AuthResponse.builder()
                .token(token)
                .refreshToken(refreshToken)
                .tokenType("Bearer")
                .expiresIn(jwtTokenProvider.getJwtExpiration() / 1000)
                .username(savedUsuario.getUsername())
                .email(savedUsuario.getEmail())
                .roles(savedUsuario.getRoles().stream()
                        .map(Role::name)
                        .collect(Collectors.toSet()))
                .issuedAt(LocalDateTime.now())
                .expiresAt(LocalDateTime.now().plusSeconds(jwtTokenProvider.getJwtExpiration() / 1000))
                .build();
    }
}
