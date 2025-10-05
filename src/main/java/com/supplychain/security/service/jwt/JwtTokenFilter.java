package com.supplychain.security.service.jwt;

import java.io.IOException;

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import com.supplychain.domain.oriented.user.entity.UserCredentialsEntity;
import com.supplychain.domain.oriented.user.persistance.UserCredentialsQueryService;
import com.supplychain.security.service.exception.SecurityRunTimeException;

import io.jsonwebtoken.Claims;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

@Component
public class JwtTokenFilter extends OncePerRequestFilter {

    private final JwtTokenUtil jwtUtil;
    private final UserCredentialsQueryService userCredentialsQueryService;

    public JwtTokenFilter(JwtTokenUtil jwtUtil, UserCredentialsQueryService userCredentialsQueryService) {
	this.jwtUtil = jwtUtil;
	this.userCredentialsQueryService = userCredentialsQueryService;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
	    throws ServletException, IOException {

	String header = request.getHeader("Authorization");

	if (header != null && header.startsWith("Bearer ")) {
	    String token = header.substring(7);

	    if (jwtUtil.validateAccessToken(token)) {
		setAuthenticationContext(token, request);
	    }
	}

	filterChain.doFilter(request, response);
    }

    private void setAuthenticationContext(String token, HttpServletRequest request) {
	UserCredentialsEntity user = getUserDetails(token);

	UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(user, null,
		user.getAuthorities());

	authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
	SecurityContextHolder.getContext().setAuthentication(authentication);
    }

    private UserCredentialsEntity getUserDetails(String token) {
	Claims claims = jwtUtil.parseClaims(token);
	String[] subjectParts = claims.getSubject().split(",");

	if (subjectParts.length < 2)
	    throw new SecurityRunTimeException("Invalid JWT subject format");

	return userCredentialsQueryService.loadUserByUsername(subjectParts[1]);
    }
}
