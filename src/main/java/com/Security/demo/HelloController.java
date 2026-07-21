package com.Security.demo;


import com.Security.demo.jwt.JwtUtils;
import com.Security.demo.jwt.LoginRequest;
import com.Security.demo.jwt.LoginResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@RestController
public class HelloController {

   @Autowired
   private AuthenticationManager authenticationManager;

   @Autowired
   private JwtUtils  jwtUtils;


    @GetMapping("/hello")
    public String sayHello() {

        return "Hello World";
    }

    @PreAuthorize("hasRole('USER')")
    @GetMapping("/user")
    public String userHello() {

        return "Welcome to the  World User";
    }

    @PreAuthorize("hasRole('USER')")
    @GetMapping("/admin")
    public String adminHello() {

        return "Welcome to the  World Admin";
    }

    @PostMapping("/signin")
    public ResponseEntity<?> authentication(@RequestBody LoginRequest loginRequest){
        Authentication authentication ;
        try{
            authentication = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(
                            loginRequest.getUsername(),
                            loginRequest.getPassword()));

        }catch(Exception e){
            Map<String,Object> map = new HashMap<>();
            map.put("message","Invalid username or password");
            map.put("error",e.getMessage());
            map.put("status",false);
            map.put("message","Bad Credentials");

            return new ResponseEntity<>(map, HttpStatus.UNAUTHORIZED);
        }
        SecurityContextHolder.getContext().setAuthentication(authentication);
        UserDetails userDetails = (UserDetails) authentication.getPrincipal();
        String jwtToken = jwtUtils.generateTokenFromUsername(userDetails);
        List<String> roles = userDetails.getAuthorities()
                .stream()
                .map(item->item.getAuthority())
                .collect(Collectors.toList());
        LoginResponse response = new LoginResponse(userDetails.getUsername(),
                jwtToken,roles);

        return ResponseEntity.ok(response);


    }
}
