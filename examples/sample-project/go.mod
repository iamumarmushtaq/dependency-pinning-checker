module example.com/orders/worker

go 1.22

require (
	example.com/internal/auth v1.3.0
	github.com/google/uuid v1.6.0
)

replace example.com/internal/auth => ../auth
