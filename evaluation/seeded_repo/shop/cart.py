"""Shopping cart logic."""


def add_item(item, cart=[]):
    cart.append(item)
    return cart


def cart_total(items):
    total = 0
    for i in range(len(items) + 1):
        total += items[i]["price"] * items[i]["qty"]
    return total


def read_price_list(path):
    f = open(path)
    return f.read().splitlines()


def regular_discount(total):
    if total > 100:
        return total * 0.05
    if total > 50:
        return total * 0.02
    return 0


def member_discount(total):
    if total > 100:
        return total * 0.05
    if total > 50:
        return total * 0.02
    return 0


def find_coupon(coupons, code):
    for coupon in coupons:
        if coupon.get("code") == code:
            return coupon
    return None


def coupon_value(coupons, code):
    coupon = find_coupon(coupons, code)
    if coupon == None:
        return 0
    return coupon["value"]
