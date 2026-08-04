#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 <YOUR NAME OR HANDLE>
# Released under the MIT License. See the LICENSE file for details.
#
"""
ccdice.py - Verifier for COLDCARD (Mk4 / Q) dice-roll entropy
============================================================================

WARNING
-------
This script is ONLY meant to verify that the Coldcard firmware correctly
implements the [Dice Roll] and [Add some dice rolls into the mix] functions.
It must NEVER be used to generate a seed that will hold funds.
Only enter throwaway test sequences, to be destroyed after verification.

REPLICATED MECHANICS (see shared/seed.py in the firmware)
--------------------------------------------------------
  Initial session [Dice Roll]  : entropy = SHA256(rolls_ascii)
  Later session   [key 4]      : entropy = SHA256(current_entropy || rolls_ascii)

  Truncation on confirm: 16 bytes for 12 words, 32 bytes for 24 words.

The official rolls.py and third-party web tools only implement the first
formula; they diverge as soon as key 4 is used.

USAGE
-----
  python3 ccdice.py --selftest     check the script against 5 public vectors
  python3 ccdice.py 12             live input, 12-word seed
  python3 ccdice.py 24             live input, 24-word seed

No external dependencies. No network access. Python 3.6+.
"""

import hashlib, sys

# Reference digest of the official English BIP39 wordlist.
# The 2048 words are embedded below (no external file is ever read).
# check_wordlist() rebuilds the canonical form of english.txt from the
# bitcoin/bips repository - one word per line, each ending with \n - and
# checks that the digest matches. This is an EQUIVALENCE check against the
# official reference, not a file read.
WORDLIST_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"

WORDS = """
    abandon ability able about above absent absorb abstract absurd abuse
    access accident account accuse achieve acid acoustic acquire across act
    action actor actress actual adapt add addict address adjust admit
    adult advance advice aerobic affair afford afraid again age agent
    agree ahead aim air airport aisle alarm album alcohol alert
    alien all alley allow almost alone alpha already also alter
    always amateur amazing among amount amused analyst anchor ancient anger
    angle angry animal ankle announce annual another answer antenna antique
    anxiety any apart apology appear apple approve april arch arctic
    area arena argue arm armed armor army around arrange arrest
    arrive arrow art artefact artist artwork ask aspect assault asset
    assist assume asthma athlete atom attack attend attitude attract auction
    audit august aunt author auto autumn average avocado avoid awake
    aware away awesome awful awkward axis baby bachelor bacon badge
    bag balance balcony ball bamboo banana banner bar barely bargain
    barrel base basic basket battle beach bean beauty because become
    beef before begin behave behind believe below belt bench benefit
    best betray better between beyond bicycle bid bike bind biology
    bird birth bitter black blade blame blanket blast bleak bless
    blind blood blossom blouse blue blur blush board boat body
    boil bomb bone bonus book boost border boring borrow boss
    bottom bounce box boy bracket brain brand brass brave bread
    breeze brick bridge brief bright bring brisk broccoli broken bronze
    broom brother brown brush bubble buddy budget buffalo build bulb
    bulk bullet bundle bunker burden burger burst bus business busy
    butter buyer buzz cabbage cabin cable cactus cage cake call
    calm camera camp can canal cancel candy cannon canoe canvas
    canyon capable capital captain car carbon card cargo carpet carry
    cart case cash casino castle casual cat catalog catch category
    cattle caught cause caution cave ceiling celery cement census century
    cereal certain chair chalk champion change chaos chapter charge chase
    chat cheap check cheese chef cherry chest chicken chief child
    chimney choice choose chronic chuckle chunk churn cigar cinnamon circle
    citizen city civil claim clap clarify claw clay clean clerk
    clever click client cliff climb clinic clip clock clog close
    cloth cloud clown club clump cluster clutch coach coast coconut
    code coffee coil coin collect color column combine come comfort
    comic common company concert conduct confirm congress connect consider control
    convince cook cool copper copy coral core corn correct cost
    cotton couch country couple course cousin cover coyote crack cradle
    craft cram crane crash crater crawl crazy cream credit creek
    crew cricket crime crisp critic crop cross crouch crowd crucial
    cruel cruise crumble crunch crush cry crystal cube culture cup
    cupboard curious current curtain curve cushion custom cute cycle dad
    damage damp dance danger daring dash daughter dawn day deal
    debate debris decade december decide decline decorate decrease deer defense
    define defy degree delay deliver demand demise denial dentist deny
    depart depend deposit depth deputy derive describe desert design desk
    despair destroy detail detect develop device devote diagram dial diamond
    diary dice diesel diet differ digital dignity dilemma dinner dinosaur
    direct dirt disagree discover disease dish dismiss disorder display distance
    divert divide divorce dizzy doctor document dog doll dolphin domain
    donate donkey donor door dose double dove draft dragon drama
    drastic draw dream dress drift drill drink drip drive drop
    drum dry duck dumb dune during dust dutch duty dwarf
    dynamic eager eagle early earn earth easily east easy echo
    ecology economy edge edit educate effort egg eight either elbow
    elder electric elegant element elephant elevator elite else embark embody
    embrace emerge emotion employ empower empty enable enact end endless
    endorse enemy energy enforce engage engine enhance enjoy enlist enough
    enrich enroll ensure enter entire entry envelope episode equal equip
    era erase erode erosion error erupt escape essay essence estate
    eternal ethics evidence evil evoke evolve exact example excess exchange
    excite exclude excuse execute exercise exhaust exhibit exile exist exit
    exotic expand expect expire explain expose express extend extra eye
    eyebrow fabric face faculty fade faint faith fall false fame
    family famous fan fancy fantasy farm fashion fat fatal father
    fatigue fault favorite feature february federal fee feed feel female
    fence festival fetch fever few fiber fiction field figure file
    film filter final find fine finger finish fire firm first
    fiscal fish fit fitness fix flag flame flash flat flavor
    flee flight flip float flock floor flower fluid flush fly
    foam focus fog foil fold follow food foot force forest
    forget fork fortune forum forward fossil foster found fox fragile
    frame frequent fresh friend fringe frog front frost frown frozen
    fruit fuel fun funny furnace fury future gadget gain galaxy
    gallery game gap garage garbage garden garlic garment gas gasp
    gate gather gauge gaze general genius genre gentle genuine gesture
    ghost giant gift giggle ginger giraffe girl give glad glance
    glare glass glide glimpse globe gloom glory glove glow glue
    goat goddess gold good goose gorilla gospel gossip govern gown
    grab grace grain grant grape grass gravity great green grid
    grief grit grocery group grow grunt guard guess guide guilt
    guitar gun gym habit hair half hammer hamster hand happy
    harbor hard harsh harvest hat have hawk hazard head health
    heart heavy hedgehog height hello helmet help hen hero hidden
    high hill hint hip hire history hobby hockey hold hole
    holiday hollow home honey hood hope horn horror horse hospital
    host hotel hour hover hub huge human humble humor hundred
    hungry hunt hurdle hurry hurt husband hybrid ice icon idea
    identify idle ignore ill illegal illness image imitate immense immune
    impact impose improve impulse inch include income increase index indicate
    indoor industry infant inflict inform inhale inherit initial inject injury
    inmate inner innocent input inquiry insane insect inside inspire install
    intact interest into invest invite involve iron island isolate issue
    item ivory jacket jaguar jar jazz jealous jeans jelly jewel
    job join joke journey joy judge juice jump jungle junior
    junk just kangaroo keen keep ketchup key kick kid kidney
    kind kingdom kiss kit kitchen kite kitten kiwi knee knife
    knock know lab label labor ladder lady lake lamp language
    laptop large later latin laugh laundry lava law lawn lawsuit
    layer lazy leader leaf learn leave lecture left leg legal
    legend leisure lemon lend length lens leopard lesson letter level
    liar liberty library license life lift light like limb limit
    link lion liquid list little live lizard load loan lobster
    local lock logic lonely long loop lottery loud lounge love
    loyal lucky luggage lumber lunar lunch luxury lyrics machine mad
    magic magnet maid mail main major make mammal man manage
    mandate mango mansion manual maple marble march margin marine market
    marriage mask mass master match material math matrix matter maximum
    maze meadow mean measure meat mechanic medal media melody melt
    member memory mention menu mercy merge merit merry mesh message
    metal method middle midnight milk million mimic mind minimum minor
    minute miracle mirror misery miss mistake mix mixed mixture mobile
    model modify mom moment monitor monkey monster month moon moral
    more morning mosquito mother motion motor mountain mouse move movie
    much muffin mule multiply muscle museum mushroom music must mutual
    myself mystery myth naive name napkin narrow nasty nation nature
    near neck need negative neglect neither nephew nerve nest net
    network neutral never news next nice night noble noise nominee
    noodle normal north nose notable note nothing notice novel now
    nuclear number nurse nut oak obey object oblige obscure observe
    obtain obvious occur ocean october odor off offer office often
    oil okay old olive olympic omit once one onion online
    only open opera opinion oppose option orange orbit orchard order
    ordinary organ orient original orphan ostrich other outdoor outer output
    outside oval oven over own owner oxygen oyster ozone pact
    paddle page pair palace palm panda panel panic panther paper
    parade parent park parrot party pass patch path patient patrol
    pattern pause pave payment peace peanut pear peasant pelican pen
    penalty pencil people pepper perfect permit person pet phone photo
    phrase physical piano picnic picture piece pig pigeon pill pilot
    pink pioneer pipe pistol pitch pizza place planet plastic plate
    play please pledge pluck plug plunge poem poet point polar
    pole police pond pony pool popular portion position possible post
    potato pottery poverty powder power practice praise predict prefer prepare
    present pretty prevent price pride primary print priority prison private
    prize problem process produce profit program project promote proof property
    prosper protect proud provide public pudding pull pulp pulse pumpkin
    punch pupil puppy purchase purity purpose purse push put puzzle
    pyramid quality quantum quarter question quick quit quiz quote rabbit
    raccoon race rack radar radio rail rain raise rally ramp
    ranch random range rapid rare rate rather raven raw razor
    ready real reason rebel rebuild recall receive recipe record recycle
    reduce reflect reform refuse region regret regular reject relax release
    relief rely remain remember remind remove render renew rent reopen
    repair repeat replace report require rescue resemble resist resource response
    result retire retreat return reunion reveal review reward rhythm rib
    ribbon rice rich ride ridge rifle right rigid ring riot
    ripple risk ritual rival river road roast robot robust rocket
    romance roof rookie room rose rotate rough round route royal
    rubber rude rug rule run runway rural sad saddle sadness
    safe sail salad salmon salon salt salute same sample sand
    satisfy satoshi sauce sausage save say scale scan scare scatter
    scene scheme school science scissors scorpion scout scrap screen script
    scrub sea search season seat second secret section security seed
    seek segment select sell seminar senior sense sentence series service
    session settle setup seven shadow shaft shallow share shed shell
    sheriff shield shift shine ship shiver shock shoe shoot shop
    short shoulder shove shrimp shrug shuffle shy sibling sick side
    siege sight sign silent silk silly silver similar simple since
    sing siren sister situate six size skate sketch ski skill
    skin skirt skull slab slam sleep slender slice slide slight
    slim slogan slot slow slush small smart smile smoke smooth
    snack snake snap sniff snow soap soccer social sock soda
    soft solar soldier solid solution solve someone song soon sorry
    sort soul sound soup source south space spare spatial spawn
    speak special speed spell spend sphere spice spider spike spin
    spirit split spoil sponsor spoon sport spot spray spread spring
    spy square squeeze squirrel stable stadium staff stage stairs stamp
    stand start state stay steak steel stem step stereo stick
    still sting stock stomach stone stool story stove strategy street
    strike strong struggle student stuff stumble style subject submit subway
    success such sudden suffer sugar suggest suit summer sun sunny
    sunset super supply supreme sure surface surge surprise surround survey
    suspect sustain swallow swamp swap swarm swear sweet swift swim
    swing switch sword symbol symptom syrup system table tackle tag
    tail talent talk tank tape target task taste tattoo taxi
    teach team tell ten tenant tennis tent term test text
    thank that theme then theory there they thing this thought
    three thrive throw thumb thunder ticket tide tiger tilt timber
    time tiny tip tired tissue title toast tobacco today toddler
    toe together toilet token tomato tomorrow tone tongue tonight tool
    tooth top topic topple torch tornado tortoise toss total tourist
    toward tower town toy track trade traffic tragic train transfer
    trap trash travel tray treat tree trend trial tribe trick
    trigger trim trip trophy trouble truck true truly trumpet trust
    truth try tube tuition tumble tuna tunnel turkey turn turtle
    twelve twenty twice twin twist two type typical ugly umbrella
    unable unaware uncle uncover under undo unfair unfold unhappy uniform
    unique unit universe unknown unlock until unusual unveil update upgrade
    uphold upon upper upset urban urge usage use used useful
    useless usual utility vacant vacuum vague valid valley valve van
    vanish vapor various vast vault vehicle velvet vendor venture venue
    verb verify version very vessel veteran viable vibrant vicious victory
    video view village vintage violin virtual virus visa visit visual
    vital vivid vocal voice void volcano volume vote voyage wage
    wagon wait walk wall walnut want warfare warm warrior wash
    wasp waste water wave way wealth weapon wear weasel weather
    web wedding weekend weird welcome west wet whale what wheat
    wheel when where whip whisper wide width wife wild will
    win window wine wing wink winner winter wire wisdom wise
    wish witness wolf woman wonder wood wool word work world
    worry worth wrap wreck wrestle wrist write wrong yard year
    yellow you young youth zebra zero zone zoo
""".split()


# --------------------------------------------------------------------------
# Embedded wordlist integrity
# --------------------------------------------------------------------------
def check_wordlist():
    """Check that the embedded wordlist matches the BIP39 reference."""
    if len(WORDS) != 2048:
        sys.exit("ERROR: embedded wordlist corrupted (%d words instead of 2048)"
                 % len(WORDS))
    blob = ("\n".join(WORDS) + "\n").encode()   # canonical english.txt form
    h = hashlib.sha256(blob).hexdigest()
    if h != WORDLIST_SHA256:
        sys.exit("ERROR: embedded wordlist altered.\n  expected : %s\n  got      : %s"
                 % (WORDLIST_SHA256, h))
    return h


# --------------------------------------------------------------------------
# BIP39: entropy -> words
# --------------------------------------------------------------------------
def entropy_to_words(entropy):
    nbits = len(entropy) * 8
    if nbits not in (128, 256):
        sys.exit("ERROR: %d-bit entropy (expected 128 or 256)" % nbits)
    cs_len = nbits // 32
    checksum = hashlib.sha256(entropy).digest()[0] >> (8 - cs_len)
    acc = (int.from_bytes(entropy, "big") << cs_len) | checksum
    total = nbits + cs_len
    return [WORDS[(acc >> (total - 11 * (i + 1))) & 0x7FF] for i in range(total // 11)]


def distribution(rolls):
    """Firmware check: warn if any face exceeds 30% of the rolls."""
    n = len(rolls)
    c = {d: rolls.count(d) for d in "123456"}
    return c, [d for d, v in c.items() if n and v / n > 0.30]


# --------------------------------------------------------------------------
# Self-test: public vectors, reproducible on a real Coldcard
# --------------------------------------------------------------------------
def _replay(nwords, blocks):
    """Replay a series of roll blocks. blocks[0]=generation, rest=key 4."""
    nbytes = 16 if nwords == 12 else 32
    seed = b""
    out = []
    for raw in blocks:
        md = hashlib.sha256(seed)
        start = md.hexdigest()
        for ch in raw:
            if ch in "123456":
                md.update(ch.encode())
        seed = md.digest()[:nbytes]
        out.append((start, seed.hex(), " ".join(entropy_to_words(seed))))
    return out


def selftest():
    h = check_wordlist()
    print("Embedded wordlist: 2048 words, matches the BIP39 reference")
    print("  SHA256 (canonical english.txt form): %s" % h)
    print("  -> wordlist integrity check, unrelated to entropy\n")

    s60 = "1" * 10 + "2" * 10 + "3" * 10 + "4" * 10 + "5" * 10 + "6" * 10
    a = _replay(12, [s60])
    b = _replay(12, [s60 + "222"])
    c = _replay(12, [s60, "222"])

    cases = [
        ("SHA256 of empty string (starting entropy)", a[0][0],
         "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        ("12 words / 60 rolls", a[0][2],
         "invite era vital lunch kangaroo ship leg erase below pilot urban protect"),
        ("12 words / 63 rolls (same session)", b[0][2],
         "valley cup sunset page loop buddy tribe matrix melt angle cargo luggage"),
        ("Re-seeding entropy after [4]", c[1][0],
         "5dd23ea0950ab9716a171affcaaf05145f9d35f8de1970d3bb2a70312a88dd7e"),
        ("12 words / 60 then [4] 222", c[1][2],
         "virus elevator corn mansion embody copper strike lonely decline cart wagon remind"),
    ]
    ok = True
    for name, got, want in cases:
        good = got == want
        ok &= good
        print("[%s] %s" % ("OK  " if good else "FAIL", name))
        if not good:
            print("       got      : %s\n       expected : %s" % (got, want))
    print("\n%s" % ("ALL TESTS PASS" if ok
                    else "FAILED - do not use this script"))
    return 0 if ok else 1


# --------------------------------------------------------------------------
# Live input: entropy refreshed after each roll, like the Coldcard
# --------------------------------------------------------------------------
def _getch():
    """Read one key without waiting for Enter. Falls back if not a terminal."""
    if not sys.stdin.isatty():
        c = sys.stdin.read(1)
        return c if c else "q"
    try:
        import termios, tty
    except ImportError:
        line = input()
        return line[0] if line else "\r"
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        ch = sys.stdin.read(1)
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
    if ch in ("\x03", "\x04"):
        raise KeyboardInterrupt
    return ch


def live(nwords):
    check_wordlist()
    nbytes = 16 if nwords == 12 else 32
    threshold = 50 if nwords == 12 else 99
    seed = b""
    block = 0
    total = 0

    print("\n" + "=" * 74)
    print("ccdice  -  %d-word seed  -  entropy refreshed on every roll" % nwords)
    print("=" * 74)
    print("  1-6     enter a roll")
    print("  ENTER   confirm the block (Coldcard OK key)")
    print("  q       quit")
    print("\n  *** TEST sequences only - never a seed that will hold funds. ***")

    while True:
        md = hashlib.sha256(seed)
        label = "GENERATION" if block == 0 else "ADD [key 4] #%d" % block
        print("\n" + "-" * 74)
        print(label)
        print("-" * 74)
        print("  Entropy BEFORE input (compare with the Coldcard screen):")
        print("  %s" % md.hexdigest())
        print()

        count = 0
        rolls = ""
        while True:
            try:
                ch = _getch()
            except KeyboardInterrupt:
                print("\n  Interrupted.")
                return
            if ch in "123456":
                md.update(ch.encode())
                rolls += ch
                count += 1
                total += 1
                print("  #%04d  [%s]  %s" % (total, ch, md.hexdigest()))
            elif ch in ("\r", "\n"):
                if count:
                    break
                print("  (no roll entered in this block)")
            elif ch in ("q", "Q"):
                print("\n  Quit.")
                return

        seed = md.digest()[:nbytes]
        words = entropy_to_words(seed)
        half = len(words) // 2

        print("\n  Entropy AFTER truncation (%d bytes):" % nbytes)
        print("  %s" % seed.hex())
        print("\n  BIP39 words (%d rolls total):" % total)
        print("  %s" % " ".join(words[:half]))
        print("  %s" % " ".join(words[half:]))

        c, bad = distribution(rolls)
        print("\n  Block distribution: "
              + "  ".join("%s:%d" % (k, c[k]) for k in "123456"))
        if bad:
            print("  !! face(s) %s above 30%% - the firmware would display"
                  % ",".join(bad))
            print("     'Distribution of dice rolls is not random'")
        if total < threshold:
            print("\n  !! TOO FEW : %d rolls (minimum %d for %d words)"
                  % (total, threshold, nwords))

        print("\n  [4] add more rolls   [q] finish")
        while True:
            try:
                ch = _getch()
            except KeyboardInterrupt:
                return
            if ch == "4":
                block += 1
                break
            if ch in ("q", "Q", "\r", "\n"):
                print("\n  Final seed: %s\n" % " ".join(words))
                return


# --------------------------------------------------------------------------
def main():
    args = sys.argv[1:]
    if args and args[0] in ("--selftest", "-t"):
        sys.exit(selftest())
    if len(args) != 1 or args[0] not in ("12", "24"):
        print(__doc__)
        sys.exit(1)
    live(int(args[0]))


if __name__ == "__main__":
    main()
