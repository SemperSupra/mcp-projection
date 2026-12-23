"""Synthetic administration boundary. The verifier is supplied by the host."""
from model import Rejected


class Administration:
    def __init__(self, catalog, verify_identity):
        self.catalog = catalog
        self.verify_identity = verify_identity

    def _actor(self, context):
        actor = self.verify_identity(context)
        if not isinstance(actor, str) or not actor:
            raise Rejected("UNAUTHENTICATED")
        return actor

    def create(self, context, expected, capability):
        return self.catalog.create(self._actor(context), expected, capability)

    def retire(self, context, expected, key):
        return self.catalog.retire(self._actor(context), expected, key)

    def put_belt(self, context, expected, name, members):
        return self.catalog.put_belt(self._actor(context), expected, name, members)

    def delete_belt(self, context, expected, name):
        return self.catalog.delete_belt(self._actor(context), expected, name)
