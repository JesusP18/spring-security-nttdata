package com.example.security.adapter.in.web;

import com.example.security.adapter.in.web.dto.UserResponse;
import com.example.security.domain.model.Usuario;
import com.example.security.domain.port.output.UsuarioRepositoryPort;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import java.time.LocalDateTime;
import java.util.stream.Collectors;

@Slf4j
@RestController
@RequestMapping("/api/users")
@RequiredArgsConstructor
@Tag(name = "User Management", description = "Protected user endpoints")
public class UserController {

    private final UsuarioRepositoryPort usuarioRepository;

    @GetMapping("/me")
    @Operation(summary = "Get current user profile", description = "Get authenticated user's profile")
    public ResponseEntity<UserResponse> getCurrentUser() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        String username = authentication.getName();

        Usuario usuario = usuarioRepository.findByUsername(username)
                .orElseThrow(() -> new RuntimeException("User not found: " + username));

        UserResponse response = UserResponse.builder()
                .id(usuario.getId())
                .username(usuario.getUsername())
                .email(usuario.getEmail())
                .fullName(usuario.getFullName())
                .roles(usuario.getRoles().stream()
                        .map(role -> role.name())
                        .collect(Collectors.toSet()))
                .createdAt(usuario.getCreatedAt())
                .build();

        return ResponseEntity.ok(response);
    }

    @GetMapping("/admin")
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Admin only endpoint", description = "Endpoint only accessible by ADMIN role")
    public ResponseEntity<String> adminEndpoint() {
        return ResponseEntity.ok("Hello Admin! You have ADMIN privileges.");
    }

    @GetMapping("/moderator")
    @PreAuthorize("hasAnyRole('ADMIN', 'MODERATOR')")
    @Operation(summary = "Moderator endpoint", description = "Endpoint accessible by ADMIN or MODERATOR roles")
    public ResponseEntity<String> moderatorEndpoint() {
        return ResponseEntity.ok("Hello Moderator! You have MODERATOR privileges.");
    }

    @GetMapping("/user")
    @PreAuthorize("hasAnyRole('USER', 'ADMIN', 'MODERATOR')")
    @Operation(summary = "User endpoint", description = "Endpoint accessible by any authenticated user")
    public ResponseEntity<String> userEndpoint() {
        return ResponseEntity.ok("Hello User! You are authenticated.");
    }
}
