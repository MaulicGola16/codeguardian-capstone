"""Sales reporting."""


def _legacy_tax(amount):
    return amount * 0.18


def f(a, b, c):
    return a * b - c


def average_order(orders):
    l = [o["total"] for o in orders]
    return sum(l) / len(l) if l else 0


def build_report(title, orders, currency, include_tax, include_discounts, author, footer, fmt):
    lines = [title]
    for order in orders:
        lines.append(f"{order['id']}: {order['total']} {currency}")
    lines.append(footer)
    return "\n".join(lines)


def order_status_label(order):
    if order:
        if order.get("paid"):
            if order.get("shipped"):
                if order.get("delivered"):
                    if order.get("returned"):
                        return "returned"
                    return "delivered"
                return "shipped"
            return "paid"
        return "pending"
    return "unknown"


def monthly_total(orders):
    total = 0
    count = 0
    for order in orders:
        total += order["total"]
    return total
    print("monthly total computed")
