# Spring Security 개요
![image](https://github.com/user-attachments/assets/1fc47c20-7b03-41d8-93b4-e619822d63b2)

* 기본적으로 Spring은 위와 같은 형태로 동작하며, DispatcherServlet은 Front-Controller로서 어떤 엔드포인트로 요청을 전달할지에 대한 책임을 갖고 있는 객체입니다.

![image](https://github.com/user-attachments/assets/6270a10f-5288-4f59-b1a0-63dfa2fa93c1)

* Spring Security는 요청이 DispatcherServlet에 닿기 전 요청을 Spring Filter를 통해 가로채서 처리합니다.

~~~java

@Configuration
@EnableWebSecurity
@RequiredArgsConstructor
public class WebSecurityConfig {

    private final JwtUtil jwtUtil;
    private final HttpRequestEndpointChecker endpointChecker;

    // 허용할 URL 목록
    private static final String[] PERMIT_URL_ARRAY = {
           "/error"
    };

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http, CustomUserDetailService customUserDetailService) throws Exception {
        http.csrf(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .exceptionHandling(exception -> exception
                        .authenticationEntryPoint(new AuthenticationEntryPoint(endpointChecker))
                        .accessDeniedHandler(new AccessDeniedHandler(endpointChecker))
                )
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(authz -> authz
                        .requestMatchers(PERMIT_URL_ARRAY)
                        .permitAll()
                        .anyRequest()
                        .authenticated()
                )
                .addFilterBefore(new JwtAuthenticationFilter(jwtUtil, customUserDetailService), UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }
}
~~~

* 기본적으로 SecurityFilterChain 객체를 Spring Bean으로 등록하면, Spring Security가 활성화되면서 내부 로직을 요청마다 처리하게 됩니다.

~~~java
@Slf4j
@RequiredArgsConstructor
@Service
public class CustomUserDetailService implements UserDetailsService {

    private final MemberRepository memberRepository;

    @Override
    public UserDetails loadUserByUsername(String id) throws UsernameNotFoundException {
        log.info("id: {}", id);
        Member member = memberRepository.findById(Long.parseLong(id))
                .orElseThrow(() -> new UsernameNotFoundException("사용자를 찾을 수 없습니다."));

        return new UserDetailsImpl(member);
    }
}
~~~

* CustomUserDetailService는 SecurityFilterChain의 매개변수로 활용되어 요청의 주인(유저)의 유효성을 검증하는 용도로 사용됩니다.
* 즉 Spring Security를 온전하게 활용하려면 CustomUserDetailService를 활성화해야 합니다.
* CustomUserDetailService는 UserDetails를 상속받은 객체를 반환값으로 사용할 수 있습니다.

~~~java
@RequiredArgsConstructor
public class UserDetailsImpl implements UserDetails {

    private final Member user;

    @Override
    public String getPassword() {
        return user.getPassword();
    }

    @Override
    public String getUsername() {
        return user.getEmail();
    }

    public UserRoleEnum getRole() {
        return user.getRole();
    }

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        // 사용자의 역할을 가져옴
        UserRoleEnum role = user.getRole();
        // 사용자의 역할에서 권한(Authority)을 가져옴
        String authority = role.getAuthority();

        // Spring Security의 SimpleGrantedAuthority를 사용하여 권한 객체를 생성
        SimpleGrantedAuthority simpleGrantedAuthority = new SimpleGrantedAuthority(authority);
        // 권한 객체를 담을 Collection을 생성
        Collection<GrantedAuthority> authorities = new ArrayList<>();
        // 생성한 권한 객체를 Collection에 추가
        authorities.add(simpleGrantedAuthority);

        // 생성한 권한 목록을 반환
        return authorities;
    }

    @Override
    public boolean isAccountNonExpired() {
        return true;
    }

    @Override
    public boolean isAccountNonLocked() {
        return true;
    }

    @Override
    public boolean isCredentialsNonExpired() {
        return true;
    }

    @Override
    public boolean isEnabled() {
        return true;
    }
}
~~~

UserDetails를 상속받으려면 보시다시피 여러 인터페이스 메서드를 구현해야 합니다. (Member Entity 내부에 넣어도 무방합니다.)

~~~java
@RequiredArgsConstructor
@Component
@Slf4j
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtUtil jwtUtil;
    private final CustomUserDetailService customUserDetailService;

    // 로그인과 회원가입은 필터를 거치지 않도록 설정
    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String requestURI = request.getRequestURI();
        return requestURI.equals("/api/user/join") || requestURI.equals("/api/user/login");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        String authorizationHeader = request.getHeader("Authorization");
        String jwt = jwtUtil.getJwtFromHeader(authorizationHeader);
        if(jwt == null){
            throw new IllegalArgumentException("JWT 토큰이 없습니다.");
        }

        if (StringUtils.hasText(jwt) && jwtUtil.validateAccessToken(jwt)) {
            Long userId = jwtUtil.getUserIdFromAccessToken(jwt);
            UserDetails userDetails = customUserDetailService.loadUserByUsername(userId.toString());

            UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
                    userDetails, null, userDetails.getAuthorities());
            authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));

            SecurityContextHolder.getContext().setAuthentication(authentication);
        }

        filterChain.doFilter(request, response);
    }
}
~~~

* Spring Security의 SecurityFilterChain 내부에 등록해둔 JwtAuthFilter를 통해, DispatcherServlet에 닿기 전 Authorization 헤더에 미리 접근해 JWT 토큰을 파싱하고 해당 토큰의 주인의 특성(권한과 식별자) 등을 조회할 수 있습니다.

~~~java
@Slf4j(topic = "JwtUtil")
@Component
public class JwtUtil {

    public static final String AUTHORIZATION_HEADER = "Authorization";
    public static final String AUTHORIZATION_KEY = "auth";
    public static final String BEARER_PREFIX = "Bearer ";
    public static final String TIME_ZONE = "timeZone";

    private final Key accessKey;
    private final Key refreshKey;
    private final long accessValidityInMilliseconds;
    private final long refreshValidityInMilliseconds;

    public JwtUtil(
            @Value("${jwt.secret.access}") String accessSecret,
            @Value("${jwt.secret.refresh}") String refreshSecret,
            @Value("${jwt.expiredIn.access}") long accessValidityInSeconds,
            @Value("${jwt.expiredIn.refresh}") long refreshValidityInSeconds) {
        this.accessKey = Keys.hmacShaKeyFor(accessSecret.getBytes());
        this.refreshKey = Keys.hmacShaKeyFor(refreshSecret.getBytes());
        this.accessValidityInMilliseconds = accessValidityInSeconds * 1000;
        this.refreshValidityInMilliseconds = refreshValidityInSeconds * 1000;
    }

    // JwtAuthenticationFilter의 successfulAuthentication()에서 사용됨 (로그인 성공 시)
    // 액세스 토큰 생성
    public String createAccessToken(Long id, List<String> roles) {
        return createToken(id, roles, accessValidityInMilliseconds, accessKey);
    }

    // 리프레시 토큰 생성
    public String createRefreshToken(Long id, List<String> roles) {
        return createToken(id, roles, refreshValidityInMilliseconds, refreshKey);
    }

    // 토큰 생성 공통 로직
    private String createToken(Long id, List<String> roles, long validityInMilliseconds, Key key) {
        Claims claims = Jwts.claims().setSubject(String.valueOf(id));
        claims.put(AUTHORIZATION_KEY, roles);
        claims.put(TIME_ZONE, "Asia/Seoul");

        Date now = new Date();
        Date validity = new Date(now.getTime() + validityInMilliseconds);

        return Jwts.builder()
                .setClaims(claims)
                .setIssuedAt(now)
                .setExpiration(validity)
                .signWith(key, SignatureAlgorithm.HS256)
                .compact();
    }

    // HTTP 요청 헤더에서 JWT 추출 메서드
    public String getJwtFromHeader(String authorizationHeader) {
        if (StringUtils.hasText(authorizationHeader) && authorizationHeader.startsWith(BEARER_PREFIX)) {
            return authorizationHeader.substring(7);  // "Bearer " 접두사 제거 후 토큰 반환
        }
        return null;
    }

    // 토큰 검증 (액세스 토큰)
    public boolean validateAccessToken(String token) {
        return validateToken(token, accessKey);
    }

    // 토큰 검증 (리프레시 토큰)
    public boolean validateRefreshToken(String token) {
        return validateToken(token, refreshKey);
    }

    // 공통 토큰 검증 로직
    private boolean validateToken(String token, Key key) {
        try {
            Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token);
            return true;
        } catch (SecurityException | MalformedJwtException | SignatureException e) {
            log.error("Invalid JWT signature, 유효하지 않는 JWT 서명 입니다.");
        } catch (ExpiredJwtException e) {
            log.error("Expired JWT token, 만료된 JWT token 입니다.");
        } catch (UnsupportedJwtException e) {
            log.error("Unsupported JWT token, 지원되지 않는 JWT 토큰 입니다.");
        } catch (IllegalArgumentException e) {
            log.error("JWT claims is empty, 잘못된 JWT 토큰 입니다.");
        }
        return false;  // 유효하지 않은 경우 false 반환
    }

    // 토큰에서 사용자 ID 추출 (액세스 토큰)
    public Long getUserIdFromAccessToken(String token) {
        return getUserIdFromToken(token, accessKey);
    }

    // 토큰에서 사용자 ID 추출 (리프레시 토큰)
    public Long getUserIdFromRefreshToken(String token) {
        return getUserIdFromToken(token, refreshKey);
    }

    // 공통 사용자 ID 추출 로직
    private Long getUserIdFromToken(String token, Key key) {
        Claims claims = Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token).getBody();
        return Long.parseLong(claims.getSubject());
    }

    public String getTimeZoneFromAccessToken(String token) {
        return getTimeZoneFromToken(token, accessKey);
    }

    public String getTimeZoneFromRefreshToken(String token) {
        return getTimeZoneFromToken(token, refreshKey);
    }

    private String getTimeZoneFromToken(String token, Key key) {
        Claims claims = Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token).getBody();
        return claims.getOrDefault(TIME_ZONE, "Asia/Seoul").toString();
    }

    // 토큰에서 사용자 권한 추출 (액세스 토큰)
    public List<String> getRolesFromAccessToken(String token) {
        return getRolesFromToken(token, accessKey);
    }

    // 토큰에서 사용자 권한 추출 (리프레시 토큰)
    public List<String> getRolesFromRefreshToken(String token) {
        return getRolesFromToken(token, refreshKey);
    }

    // 공통 권한 추출 로직
    private List<String> getRolesFromToken(String token, Key key) {
        Claims claims = Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token).getBody();
        return (List<String>) claims.get(AUTHORIZATION_KEY);
    }
}
~~~

* JWT 토큰을 관리하는 책임을 갖는 JwtUtil을 생성합니다. (각 서비스에 맞게 사용하며, JwtProvider로 작명해도 무방합니다.

* Spring Security 도입 직후 필터링 기능으로 인해, 만약 유효하지 않은 URL에 접근하게 된다고 해도 404가 터지기 전에 필터로 인해 403이 먼저 발생하는 문제가 있습니다.
* 이를 해결하기 위해 다음과 같은 형태로 예외처리를 먼저 수행하도록 설정할 수 있습니다.

~~~java
@RequiredArgsConstructor
public class AuthenticationEntryPoint extends Http403ForbiddenEntryPoint {

    private final HttpRequestEndpointChecker endpointChecker;

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response,
                         AuthenticationException authException) throws IOException {
        if (!endpointChecker.isEndpointExist(request)) {
            response.sendError(HttpServletResponse.SC_NOT_FOUND, "Resource not found");
        } else {
            super.commence(request, response, authException);
        }
    }
}

package csw.practice.security.auth.component.handler;

import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.DispatcherServlet;
import org.springframework.web.servlet.HandlerExecutionChain;
import org.springframework.web.servlet.HandlerMapping;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

@Slf4j
@Component
@RequiredArgsConstructor
public class HttpRequestEndpointChecker {

    private final DispatcherServlet servlet;

    // URI 엔드포인트 존재 여부 확인하여 Spring Security가 403을 띄우기 전에 404를 감지하도록 함
    public boolean isEndpointExist(HttpServletRequest request) {
        for (HandlerMapping handlerMapping : servlet.getHandlerMappings()) {
            try {
                if (handlerMapping instanceof RequestMappingHandlerMapping) {
                    HandlerExecutionChain foundHandler = handlerMapping.getHandler(request);
                    if (foundHandler != null) {
                        return true;
                    }
                }
            } catch (Exception e) {
                return false;
            }
        }
        return false;
    }
}



    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http, CustomUserDetailService customUserDetailService) throws Exception {
        http.csrf(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .exceptionHandling(exception -> exception
                        .authenticationEntryPoint(new AuthenticationEntryPoint(endpointChecker))
                        .accessDeniedHandler(new AccessDeniedHandler(endpointChecker))
                )
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(authz -> authz
                        .requestMatchers(PERMIT_URL_ARRAY)
                        .permitAll()
                        .anyRequest()
                        .authenticated()
                )
                .addFilterBefore(new JwtAuthenticationFilter(jwtUtil, customUserDetailService), UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }
~~~


# res.locals를 대체하기 위한 ArgumentResolver
* 이제 현재 Express.js 기준 res.locals를 통해 접근하던 user의 정보(id, timeZone)을 Spring에서는 어떻게 가져오는지에 대해 정리하겠습니다.

* Spring에선 [ArgumentResolver 객체](https://kangworld.tistory.com/289?category=1046681)를 통해 유저의 요청을 본격적으로 처리하기 전, JWT 토큰을 먼저 파싱하여 유저와 관련된 정보를 미리 확보할 수 있습니다.
* 이후 관련 정보를 @UserInfoAnnotation 등의 "어노테이션이 붙은 객체"로 변환하여 Controller에 삽입할 수 있습니다.

~~~java
@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.PARAMETER)
public @interface UserInfoAnnotation {
}
~~~

~~~java
@Component
@RequiredArgsConstructor
public class UserArgumentResolver implements HandlerMethodArgumentResolver {

    private final JwtUtil jwtUtil;
    private final MemberRepository memberRepository;

    @Override
    public boolean supportsParameter(MethodParameter parameter) {
        return parameter.hasParameterAnnotation(UserInfoAnnotation.class) && parameter.getParameterType().equals(UserInfo.class);
    }

    @Override
    public UserInfo resolveArgument(MethodParameter parameter, ModelAndViewContainer mavContainer, NativeWebRequest webRequest, WebDataBinderFactory binderFactory) {
        HttpServletRequest request = (HttpServletRequest) webRequest.getNativeRequest();
        String authorizationHeader = request.getHeader("Authorization");
        String jwt = jwtUtil.getJwtFromHeader(authorizationHeader);
        Long userId = jwtUtil.getUserIdFromAccessToken(jwt);
        Member member = memberRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found"));
        return new UserInfo(userId, member.getTimeZone());
    }
}

~~~


* 작성된 Resolver를 Config로 등록합니다.

~~~java
@Configuration
@RequiredArgsConstructor
public class WebResolverConfig implements WebMvcConfigurer {

    private final UserArgumentResolver userArgumentResolver;

    @Override
    public void addArgumentResolvers(List<HandlerMethodArgumentResolver> resolvers) {
        resolvers.add(userArgumentResolver);
    }
}
~~~

* Controller에 어노테이션을 삽입하면, 이제 이 API가 호출될 때 **실제로 코드 내부에 들어오기 직전 UserArgumentResolver가 실행되어 어노테이션을 바탕으로 유저 정보 객체를 제공할 수 있게 됩니다. 이를 통해 비즈니스 로직 내부에 JWT 토큰을 검증하는 부분을 Express.js의 미들웨어처럼 분리할 수 있습니다. **

~~~java
    @GetMapping("/example")
    public ResponseEntity<String> example(@UserInfoAnnotation UserInfo userInfo) {
        log.info("User ID: {}", userInfo.getUserId());
        log.info("Time Zone: {}", userInfo.getTimeZone());

        return ResponseEntity.ok("Success");
    }
~~~

