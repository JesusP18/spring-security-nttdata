package com.example.security.config;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

@Slf4j
@Component
public class BruteForceProtection {

    private static final int MAX_FAILED_ATTEMPTS = 5;
    private static final long LOCK_TIME_DURATION = 30 * 60 * 1000; // 30 minutes

    private final Map<String, AtomicInteger> failedAttempts = new ConcurrentHashMap<>();
    private final Map<String, Long> lockTime = new ConcurrentHashMap<>();

    public void recordFailedAttempt(String username) {
        failedAttempts.computeIfAbsent(username, k -> new AtomicInteger(0))
                .incrementAndGet();
        log.info("Failed login attempt for user: {}, attempts: {}", username, 
                failedAttempts.get(username).get());
    }

    public void resetFailedAttempts(String username) {
        failedAttempts.remove(username);
        lockTime.remove(username);
    }

    public boolean isBlocked(String username) {
        if (!failedAttempts.containsKey(username)) {
            return false;
        }

        int attempts = failedAttempts.get(username).get();
        if (attempts >= MAX_FAILED_ATTEMPTS) {
            Long lockTimeValue = lockTime.get(username);
            if (lockTimeValue == null) {
                lockTime.put(username, System.currentTimeMillis());
                log.warn("User {} blocked due to {} failed attempts", username, attempts);
                return true;
            }

            long elapsed = System.currentTimeMillis() - lockTimeValue;
            if (elapsed < LOCK_TIME_DURATION) {
                log.warn("User {} is locked out. Try again in {} seconds", 
                        username, (LOCK_TIME_DURATION - elapsed) / 1000);
                return true;
            } else {
                // Lock period expired, reset
                resetFailedAttempts(username);
                log.info("User {} lockout period expired, resetting attempts", username);
                return false;
            }
        }

        return false;
    }

    public int getFailedAttempts(String username) {
        AtomicInteger attempts = failedAttempts.get(username);
        return attempts != null ? attempts.get() : 0;
    }

    public long getRemainingLockTime(String username) {
        Long lockTimeValue = lockTime.get(username);
        if (lockTimeValue == null) {
            return 0;
        }

        long elapsed = System.currentTimeMillis() - lockTimeValue;
        long remaining = LOCK_TIME_DURATION - elapsed;
        return remaining > 0 ? remaining / 1000 : 0;
    }
}
