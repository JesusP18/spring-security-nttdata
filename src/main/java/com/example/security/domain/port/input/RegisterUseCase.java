package com.example.security.domain.port.input;

import com.example.security.adapter.in.web.dto.AuthResponse;
import com.example.security.adapter.in.web.dto.RegisterRequest;

public interface RegisterUseCase {

    AuthResponse register(RegisterRequest request);
}
