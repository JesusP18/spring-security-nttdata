package com.example.security.config;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.concurrent.TimeUnit;

@Configuration
public class MetricsConfig {

    private final MeterRegistry meterRegistry;

    public MetricsConfig(MeterRegistry meterRegistry) {
        this.meterRegistry = meterRegistry;
    }

    @Bean
    public Counter loginSuccessCounter() {
        return Counter.builder("security.login.success")
                .description("Number of successful login attempts")
                .tag("type", "authentication")
                .register(meterRegistry);
    }

    @Bean
    public Counter loginFailureCounter() {
        return Counter.builder("security.login.failure")
                .description("Number of failed login attempts")
                .tag("type", "authentication")
                .register(meterRegistry);
    }

    @Bean
    public Counter registrationCounter() {
        return Counter.builder("security.registration.total")
                .description("Number of user registrations")
                .tag("type", "registration")
                .register(meterRegistry);
    }

    @Bean
    public Counter bruteForceBlockedCounter() {
        return Counter.builder("security.bruteforce.blocked")
                .description("Number of blocked brute force attempts")
                .tag("type", "security")
                .register(meterRegistry);
    }

    @Bean
    public Timer loginTimer() {
        return Timer.builder("security.login.duration")
                .description("Time taken for login operations")
                .publishPercentiles(0.5, 0.95, 0.99)
                .register(meterRegistry);
    }
}
