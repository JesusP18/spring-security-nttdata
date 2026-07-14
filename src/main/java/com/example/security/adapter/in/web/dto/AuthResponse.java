package com.example.security.adapter.in.web.dto;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.util.Set;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class AuthResponse {

    private String token;
    private String refreshToken;
    private String tokenType;
    private long expiresIn;
    private String username;
    private String email;
    private Set<String> roles;
    private LocalDateTime issuedAt;
    private LocalDateTime expiresAt;
}
