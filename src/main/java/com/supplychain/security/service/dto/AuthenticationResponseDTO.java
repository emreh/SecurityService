package com.supplychain.security.service.dto;

import lombok.Builder;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.Setter;
import lombok.ToString;

@Getter
@Setter
@Builder
@EqualsAndHashCode
@ToString
public class AuthenticationResponseDTO {

    private String userName;
    private String name;
    private String lastName;
    private String token;
}
