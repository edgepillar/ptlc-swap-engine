#!/usr/bin/env python3
"""What a peer needs to hold an Unlock back by driving up the price of plasma.

After each momentum, go-zenon sets a price for fused plasma and one for proof
of work (`dp/dp.go` at e4d3b59). A pillar takes the blocks that pay the most
for their size first, and none that pays less than the price. So a peer who
prepares need not outbid an Unlock:

- they use more of both kinds of plasma than the targets, until both prices are
  above what the Unlock can pay;
- from then on a quarter of a momentum's base plasma of each kind keeps the
  prices there.

The fused plasma is back with each momentum. The proof of work can all be done
in advance: a nonce binds only an address and its newest block, and new
addresses cost nothing.

`docs/SAFETY.md` quotes what this script prints. It is a model and proves
nothing: a momentum comes every ten seconds, nobody else uses plasma, and the
peer's blocks always arrive in time. The party pays with all its fused plasma
and the best nonce that it has found, which is drawn at random.

Usage: scripts/hold_model.py [fused QSR [million hashes a second]]
"""

import math
import random
import sys

# go-zenon's default plasma variables, and the base plasma of a v1a Unlock.
TARGET = 1_050_000
MOST = 4 * TARGET
UNLOCK = 84_380
SMALLEST = 21_000

PER_QSR = 2_100
PER_PLASMA = 1_500
# The most work that the engine asks for in Alice's first Unlock.
FIRST = 1_000_000_000 // PER_PLASMA
# An hour of one fast graphics card at an assumed 5·10^9 hashes a second.
CARD_HOUR = 5 * 10**9 * 3_600
RUNS = 1_000


def next_price(price, used):
    """`nextResourcePrice`: a twentieth of the relative distance to the target,
    at most a tenth, and never below the least price."""
    change = (used - TARGET) * price // TARGET // 20
    price = max(min(price + change, price * 110 // 100), price * 90 // 100)
    return max(price, 1_000)


def level(fused, work, prices):
    """How many times the price an Unlock pays."""
    by_fusion, by_work = prices
    worth = fused * by_work + work * by_fusion
    return worth * 1_000 / (UNLOCK * by_fusion * by_work)


def is_valid(fused, work, prices):
    """`ValidPrice` for an Unlock."""
    by_fusion, by_work = prices
    floor = SMALLEST * by_fusion // 1_000 * by_work * UNLOCK
    return (fused * by_work + work * by_fusion) * SMALLEST >= floor


class Party:
    """A party that searches on while its Unlock waits."""

    def __init__(self, rate, work=0):
        self.tries = rate * 10
        self.work = work

    def search(self):
        """Ten more seconds. The best of n nonces is worth n / -ln(u)."""
        found = self.tries / -math.log(random.random()) / PER_PLASMA
        self.work = max(self.work, int(found))


def plan(fused, rate, minutes, short=0.1, risk=0.1):
    """The prices at which the party's fused plasma falls short by the share
    `short`, and finds the work for that in time with probability `risk`."""
    by_fusion = int(1_000 * fused / UNLOCK / (1 - short)) + 1
    best = rate * 60 * minutes / -math.log(1 - risk) / PER_PLASMA
    by_work = int(1_000 * best / (short * UNLOCK)) + 1
    return max(by_fusion, 1_000), max(by_work, 1_000)


def cost(used, price):
    """The plasma that blocks with base plasma `used` pay at `price`."""
    return used * price / 1_000


def drive_up(goal, plasma):
    """From the least prices to `goal` with `plasma` of fused plasma in each
    momentum. Returns the prices, the momentums and the hashes."""
    prices, momentums, hashes = (1_000, 1_000), 0, 0
    while prices[0] < goal[0] or prices[1] < goal[1]:
        fused = min(3 * TARGET, int(plasma * 1_000 / prices[0]))
        fused = fused if prices[0] < goal[0] else TARGET
        work = min(3 * TARGET, MOST - fused) if prices[1] < goal[1] else TARGET
        hashes += cost(work, prices[1]) * PER_PLASMA
        prices = next_price(prices[0], fused), next_price(prices[1], work)
        momentums += 1
    return prices, momentums, hashes


def hold_bob(fused, rate, minutes):
    """Alice drives the prices up before she shows Bob `t`, and holds them."""
    goal = plan(fused, rate, minutes)
    plasma = cost(TARGET, goal[0]) * 1.01
    prices, momentums, hashes = drive_up(goal, plasma)
    hashes += 6 * minutes * cost(TARGET, prices[1]) * PER_PLASMA
    held = 0
    for _ in range(RUNS):
        bob = Party(rate)
        for _ in range(6 * minutes):
            bob.search()
            if is_valid(fused, bob.work, prices):
                break
        else:
            held += 1
    return plasma / PER_QSR, hashes / CARD_HOUR, momentums / 6, held / RUNS


def hold_alice(fused, rate, minutes):
    """Alice's first Unlock does not go out below the price. So Bob drives the
    price of fused plasma up to where hers pays it only just, and that of work
    much further, which she does not need then. The rest of the way he keeps the
    momentums full, with blocks that pay more than her Unlock."""
    goal = plan(fused, rate, minutes)
    plasma = cost(TARGET, goal[0]) * 1.05
    start = max(int(1_000 * fused / UNLOCK * 0.965), 1_000), min(goal[1], 1_000_000)
    while not is_valid(fused, FIRST, start):
        start = start[0], start[1] * 99 // 100
    _, momentums, before = drive_up(start, plasma)
    held, total = 0, 0
    for _ in range(RUNS):
        alice, prices, hashes, able = Party(rate, FIRST), start, before, True
        for _ in range(6 * minutes):
            valid = is_valid(fused, alice.work, prices)
            more = level(fused, alice.work, prices) * 1.001 if valid else 1
            use = min(3 * TARGET, int(plasma * 1_000 / prices[0] / more))
            use = use if prices[0] < goal[0] else min(use, TARGET)
            if valid and use < TARGET:
                able = False
                break
            work = MOST - use if valid or prices[1] < goal[1] else TARGET
            hashes += cost(work, prices[1]) * more * PER_PLASMA
            prices = next_price(prices[0], use), next_price(prices[1], work)
            alice.search()
        held += able
        total += hashes if able else 0
    hours = total / max(held, 1) / CARD_HOUR
    return plasma / PER_QSR, hours, momentums / 6, held / RUNS


def work_alone(fused, rate, minutes):
    """The hours of one card that fill every momentum with proof of work. That
    raises its price by a tenth each time, and with it the worth of the party's
    fused plasma. A party without any falls below the price in the end, and then
    a quarter of a momentum is enough."""
    prices, hashes = (1_000, 1_000), 0
    for momentum in range(6 * minutes):
        best = int(rate * 10 * (momentum + 1) / -math.log(0.9) / PER_PLASMA)
        full = is_valid(fused, best, prices)
        more = level(fused, best, prices) * 1.001 if full else 1
        work = MOST if full else TARGET
        hashes += cost(work, prices[1]) * more * PER_PLASMA
        prices = 1_000, next_price(prices[1], work)
    return hashes / CARD_HOUR


def main():
    numbers = [float(argument) for argument in sys.argv[1:]]
    qsr = int(numbers[0]) if numbers else 1_000
    rate = (numbers[1] if len(numbers) > 1 else 6) * 1e6
    fused = qsr * PER_QSR
    random.seed(1)
    print(f"A party with {qsr:,} fused QSR and {rate / 1e6:g} million hashes a second.")
    print("The prices are driven up before the Unlock goes out, and held there:")
    for name, hold, times in (
        ("Bob's Unlock", hold_bob, (15, 30, 60, 120)),
        ("Alice's first Unlock", hold_alice, (15, 30, 60)),
    ):
        for minutes in times:
            needs, hours, ahead, held = hold(fused, rate, minutes)
            print(
                f"  {name}, {minutes} minutes: {needs:,.0f} fused QSR, {hours:,.0f} hours"
                f" of one card; {ahead:.0f} minutes ahead; held in {held:.0%} of the runs",
                flush=True,
            )
    print("Without fused QSR, every momentum is full of proof of work:")
    for minutes in (5, 10, 15, 20, 30):
        print(f"  {minutes} minutes: {work_alone(fused, rate, minutes):,.0f} hours of one card")


if __name__ == "__main__":
    main()
