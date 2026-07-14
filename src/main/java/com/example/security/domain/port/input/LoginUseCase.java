package com.example.security.domain.port.input;

import com.example.security.adapter.in.web.dto.AuthResponse;
import com.example.security.adapter.in.web.dto.LoginRequest;

public interface LoginUseCase {

    AuthResponse login(LoginRequest request);
}
