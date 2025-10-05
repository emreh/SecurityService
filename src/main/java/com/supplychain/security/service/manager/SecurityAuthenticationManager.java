package com.supplychain.security.service.manager;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Service;

import com.supplychain.domain.oriented.user.entity.UserCredentialsEntity;
import com.supplychain.security.service.dto.AuthenticationRequestDTO;
import com.supplychain.security.service.dto.AuthenticationResponseDTO;
import com.supplychain.security.service.exception.SecurityRunTimeException;
import com.supplychain.security.service.jwt.JwtTokenUtil;

import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class SecurityAuthenticationManager {

    private final AuthenticationManager authenticationManager;
    private final JwtTokenUtil jwtUtil;

    public AuthenticationResponseDTO login(AuthenticationRequestDTO request) {
	try {
	    Authentication authentication = authenticationManager.authenticate(
		    new UsernamePasswordAuthenticationToken(request.getUserName(), request.getPassword()));

	    UserCredentialsEntity user = (UserCredentialsEntity) authentication.getPrincipal();
	    String accessToken = jwtUtil.generateAccessToken(user);

	    AuthenticationResponseDTO response = AuthenticationResponseDTO.builder().token(accessToken)
		    .name(user.getName()).lastName(user.getLastName()).build();

	    return response;

	} catch (BadCredentialsException ex) {
	    throw new SecurityRunTimeException(
		    "Exception On Authentication Of User " + request.getUserName() + ", Exception is => ", ex);
	}
    }
}
