package com.supplychain.security.service.jwt;

import org.apache.logging.log4j.util.Strings;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import com.supplychain.security.service.exception.SecurityRunTimeException;

@Component
public class SecurityUtil {

    private final PasswordEncoder passwordEncoder;

    public SecurityUtil(PasswordEncoder passwordEncoder) {
	this.passwordEncoder = passwordEncoder;
    }

    public String encodePassword(String cleanPassword) {
	if (Strings.isNotBlank(cleanPassword)) {
	    return passwordEncoder.encode(cleanPassword);
	}

	throw new SecurityRunTimeException("Input Password is null or empty");
    }
}
