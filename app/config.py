import os

from dotenv import load_dotenv

load_dotenv()

DATABASE_URL = os.environ["DATABASE_URL"]
RP_ID = os.environ["RP_ID"]
ORIGIN = os.environ["ORIGIN"]
CHALLENGE_TTL_SECONDS = int(os.environ["CHALLENGE_TTL_SECONDS"])
SESSION_TTL_SECONDS = int(os.environ["SESSION_TTL_SECONDS"])