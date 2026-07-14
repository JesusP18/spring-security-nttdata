package com.example.security.domain.port.input;

import com.example.security.adapter.in.web.dto.AuthResponse;

public interface RefreshTokenUseCase {

    AuthResponse refreshToken(String refreshToken);
}
