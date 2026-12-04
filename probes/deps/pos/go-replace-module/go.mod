module example.com/probe

go 1.22

require github.com/golang-jwt/jwt v3.2.2+incompatible

replace github.com/golang-jwt/jwt => github.com/example/jwt-fork v3.2.3
