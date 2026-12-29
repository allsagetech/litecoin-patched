"""Expected private Signet DRIVE issuance in atoms. Vaulted LTC is accounted for separately."""

ATOMS = 10**18
PREMINE = 3_750_000_000 * ATOMS
PREMINE_RECIPIENT = "2e852519888fe0722510a2afc60c0630ca6a78ed"
INTERVAL = 3_000_000
HALVINGS = 3
MATURITY = 100
INITIAL_SUBSIDY = 2_500 * ATOMS


def subsidy(height):
    """Reward for an active block. Genesis contains only the premine."""
    if height < 1:
        return 0
    era = min((height - 1) // INTERVAL, HALVINGS)
    return INITIAL_SUBSIDY >> era


def issued(height):
    """Gross DRIVE issued through the given last paying block, including genesis."""
    total = PREMINE
    for era in range(HALVINGS + 1):
        blocks = height - era * INTERVAL
        if blocks <= 0:
            break
        if era < HALVINGS:
            blocks = min(blocks, INTERVAL)
        total += blocks * (INITIAL_SUBSIDY >> era)
    return total
