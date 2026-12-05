-- Payment/order state must only be changed by trusted server code and verified Stripe webhooks.
revoke update(status) on orders from authenticated;