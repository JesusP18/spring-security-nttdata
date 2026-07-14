package com.example.security.application.service;

import com.example.security.domain.port.input.LogoutUseCase;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Slf4j
@Service
@RequiredArgsConstructor
public class LogoutService implements LogoutUseCase {

    @Override
    @Transactional
    public void logout(String username) {
        log.info("User logging out: {}", username);
        
        // Clear security context
        SecurityContextHolder.clearContext();
        
        log.info("User logged out successfully: {}", username);
    }
}
