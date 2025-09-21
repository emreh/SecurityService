package com.supplychain.security.service.controller;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.supplychain.security.service.dto.AuthenticationRequestDTO;
import com.supplychain.security.service.manager.SecurityAuthenticationManager;

import lombok.RequiredArgsConstructor;

@RestController
@RequestMapping(value = "/authentication")
@Validated
@RequiredArgsConstructor
public class AuthenticationController {

    private final SecurityAuthenticationManager securityAuthentication;
 
    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody AuthenticationRequestDTO request) {
	try {
	    return ResponseEntity.ok().body(securityAuthentication.login(request));
	} catch (BadCredentialsException ex) {
	    return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
	}
    }
}
