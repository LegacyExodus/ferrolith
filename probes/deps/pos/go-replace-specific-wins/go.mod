module example.com/probe

go 1.22

require example.org/tls v1.0.0

replace (
	example.org/tls => example.org/tls-any v9.9.9
	example.org/tls v1.0.0 => example.org/tls-pinned v1.0.1
)
