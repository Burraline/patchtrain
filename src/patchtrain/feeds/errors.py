"""Errors shared by every feed module."""


class FeedError(Exception):
    """A feed could not be fetched or understood.

    Messages describe the problem but never include feed content.
    """


class FetchError(FeedError):
    """The network request failed or broke a safety limit."""


class FeedFormatError(FeedError):
    """The downloaded data does not match the expected format."""


class NotFoundError(FetchError):
    """The server answered 404: the feed has no file at that address."""
