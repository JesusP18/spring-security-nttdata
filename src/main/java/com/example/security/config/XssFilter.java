package com.example.security.config;

import jakarta.servlet.*;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.regex.Pattern;

@Slf4j
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class XssFilter implements Filter {

    private static final Pattern SCRIPT_PATTERN = Pattern.compile(
            "<script[^>]*>.*?</script>",
            Pattern.CASE_INSENSITIVE | Pattern.DOTALL
    );

    private static final Pattern EVENT_HANDLER_PATTERN = Pattern.compile(
            "on\\w+\\s*=",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern JAVASCRIPT_PATTERN = Pattern.compile(
            "javascript:",
            Pattern.CASE_INSENSITIVE
        );

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        chain.doFilter(new XssRequestWrapper((HttpServletRequest) request), response);
    }

    public static class XssRequestWrapper extends HttpServletRequestWrapper {

        public XssRequestWrapper(HttpServletRequest request) {
            super(request);
        }

        @Override
        public String[] getParameterValues(String parameter) {
            String[] values = super.getParameterValues(parameter);
            if (values == null) {
                return null;
            }

            String[] cleanValues = new String[values.length];
            for (int i = 0; i < values.length; i++) {
                cleanValues[i] = sanitize(values[i]);
            }
            return cleanValues;
        }

        @Override
        public String getParameter(String parameter) {
            String value = super.getParameter(parameter);
            return value != null ? sanitize(value) : null;
        }

        private String sanitize(String value) {
            if (value == null) {
                return null;
            }

            String cleaned = value;

            // Remove script tags
            cleaned = SCRIPT_PATTERN.matcher(cleaned).replaceAll("");

            // Remove event handlers
            cleaned = EVENT_HANDLER_PATTERN.matcher(cleaned).replaceAll("");

            // Remove javascript: protocol
            cleaned = JAVASCRIPT_PATTERN.matcher(cleaned).replaceAll("");

            // HTML encode special characters
            cleaned = cleaned
                    .replace("&", "&amp;")
                    .replace("<", "&lt;")
                    .replace(">", "&gt;")
                    .replace("\"", "&quot;")
                    .replace("'", "&#x27;");

            if (!value.equals(cleaned)) {
                log.warn("XSS attempt detected and sanitized. Original: {}", value);
            }

            return cleaned;
        }
    }
}
