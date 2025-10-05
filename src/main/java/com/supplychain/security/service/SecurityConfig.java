package com.supplychain.security.service;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

import com.supplychain.domain.oriented.user.persistance.UserCredentialsQueryService;
import com.supplychain.security.service.jwt.AuthEntryPointJwt;
import com.supplychain.security.service.jwt.JwtTokenFilter;

import lombok.RequiredArgsConstructor;

@Configuration
@EnableWebSecurity(debug = true)
@EnableMethodSecurity
@RequiredArgsConstructor
public class SecurityConfig {

    private final UserCredentialsQueryService userCredentialsQueryService;
    private final AuthEntryPointJwt unauthorizedHandler;
    private final JwtTokenFilter jwtTokenFilter;

    @Bean
    PasswordEncoder passwordEncoder() {
	return new BCryptPasswordEncoder();
    }

    // AuthenticationProvider برای UserDetailsService و PasswordEncoder
    @Bean
    AuthenticationProvider authenticationProvider() {
	DaoAuthenticationProvider provider = new DaoAuthenticationProvider();
	provider.setUserDetailsService(userCredentialsQueryService);
	provider.setPasswordEncoder(passwordEncoder());
	return provider;
	// For Spring Boot 4
//	return DaoAuthenticationProvider.builder()
//	        .userDetailsService(userCredentialsQueryService)
//	        .passwordEncoder(passwordEncoder())
//	        .build();
    }

    // AuthenticationManager بر اساس AuthenticationProvider
    @Bean
    AuthenticationManager authenticationManager(AuthenticationConfiguration config) throws Exception {
	return config.getAuthenticationManager();
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
	return http.cors(cors -> cors.disable()).csrf(csrf -> csrf.disable())
		.exceptionHandling(ex -> ex.authenticationEntryPoint(unauthorizedHandler))
		.sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
		.authorizeHttpRequests(
			auth -> auth.requestMatchers("/authentication/login").permitAll().anyRequest().authenticated())
		.authenticationProvider(authenticationProvider())
		.addFilterBefore(jwtTokenFilter, UsernamePasswordAuthenticationFilter.class).build();
    }
}
