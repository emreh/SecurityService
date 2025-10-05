package com.supplychain.security.service.jwt;

import java.util.Date;

import javax.crypto.SecretKey;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.supplychain.domain.oriented.role.mapper.UserRoleEntityToDTOMapper;
import com.supplychain.domain.oriented.user.entity.UserCredentialsEntity;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import jakarta.annotation.PostConstruct;

@Component
public class JwtTokenUtil {

    private static final Logger LOGGER = LoggerFactory.getLogger(JwtTokenUtil.class);

    private static final long EXPIRE_DURATION = 2 * 60 * 60 * 1000; // 2h

    @Value("${app.jwt.secret}")
    private String SECRET_KEY_STRING;

    private SecretKey secretKey;

    private final UserRoleEntityToDTOMapper userRoleEntityToDTOMapper;

    public JwtTokenUtil(UserRoleEntityToDTOMapper userRoleEntityToDTOMapper) {
	this.userRoleEntityToDTOMapper = userRoleEntityToDTOMapper;
    }

    @PostConstruct
    private void init() {
	// کلید رو از base64 به SecretKey تبدیل می‌کنیم
	this.secretKey = Keys.hmacShaKeyFor(Decoders.BASE64.decode(SECRET_KEY_STRING));
    }

    public String generateAccessToken(UserCredentialsEntity user) {
	String rolesJson = "";
	try {
	    ObjectMapper objectMapper = new ObjectMapper();
	    rolesJson = objectMapper
		    .writeValueAsString(userRoleEntityToDTOMapper.convertToDtoSetToList(user.getRoleSet()));
	} catch (Exception e) {
	    LOGGER.error("Error serializing roles", e);
	}

	Date now = new Date();
	Date exp = new Date(now.getTime() + EXPIRE_DURATION);

	return Jwts.builder().subject(user.getId() + "," + user.getUsername()).issuer("LoanSita")
		.claim("roles", rolesJson).issuedAt(now).expiration(exp).signWith(secretKey) // ✅ الگوریتم داخل کلید
											     // مشخصه
		.compact();
    }

    public boolean validateAccessToken(String token) {
	try {
	    Jwts.parser().verifyWith(secretKey) // ✅ به جای setSigningKey
		    .build().parseSignedClaims(token);
	    return true;
	} catch (Exception ex) {
	    LOGGER.error("Invalid JWT: {}", ex.getMessage());
	    return false;
	}
    }

    public String getSubject(String token) {
	return parseClaims(token).getSubject();
    }

    public Claims parseClaims(String token) {
	return Jwts.parser().verifyWith(secretKey).build().parseSignedClaims(token).getPayload();
    }
}