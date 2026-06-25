import stripe
import logging
from django.conf import settings
from django.http import HttpResponse, HttpResponseBadRequest
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST
from django.db import transaction, IntegrityError

from .models import UserBalance, LedgerTransaction

logger = logging.getLogger(__name__)
stripe.api_key = settings.STRIPE_SECRET_KEY

@csrf_exempt
@require_POST
def stripe_webhook_view(request):
    """
    Secure endpoint to receive Stripe webhooks.
    Validates cryptographic signatures and ensures idempotent financial transactions.
    """
    payload = request.body
    sig_header = request.META.get('HTTP_STRIPE_SIGNATURE')
    
    if not sig_header:
        logger.warning("Webhook missing Stripe signature.")
        return HttpResponseBadRequest("Missing signature")

    try:
        # 1. Cryptographic Validation: Prevents bad actors from faking payment events
        event = stripe.Webhook.construct_event(
            payload, sig_header, settings.STRIPE_WEBHOOK_SECRET
        )
    except ValueError:
        logger.error("Invalid payload received in Stripe webhook.")
        return HttpResponseBadRequest("Invalid payload")
    except stripe.error.SignatureVerificationError:
        logger.error("Invalid signature in Stripe webhook. Possible spoofing attempt.")
        return HttpResponseBadRequest("Invalid signature")

    # 2. Event Routing
    if event['type'] == 'checkout.session.completed':
        session = event['data']['object']
        handle_successful_payment(session)

    # Always return 200 OK to Stripe immediately so they stop retrying
    return HttpResponse(status=200)

def handle_successful_payment(session):
    """
    Processes the financial ledger update.
    Wrapped in an atomic transaction to ensure database consistency.
    """
    payment_intent_id = session.get('payment_intent')
    customer_email = session.get('customer_details', {}).get('email')
    
    # In a real scenario, map the product/price ID to the correct credit amount
    credits_purchased = 100  

    try:
        # 3. Database Atomicity: If any step fails, the whole block is rolled back
        with transaction.atomic():
            # Get the user's balance record, locking the row to prevent concurrent race conditions
            balance_record = UserBalance.objects.select_for_update().get(user__email=customer_email)
            
            # 4. Idempotency Check (The Ledger protection)
            # The database 'unique=True' constraint on stripe_payment_intent will raise an 
            # IntegrityError if Stripe sends the exact same webhook twice.
            LedgerTransaction.objects.create(
                balance=balance_record,
                stripe_payment_intent=payment_intent_id,
                amount=credits_purchased,
                transaction_type=LedgerTransaction.TransactionType.PURCHASE
            )
            
            # Only update the available balance if the transaction was safely recorded
            balance_record.available_credits += credits_purchased
            balance_record.save(update_fields=['available_credits', 'updated_at'])
            
            logger.info(f"Successfully credited {credits_purchased} to {customer_email}")

    except UserBalance.DoesNotExist:
        logger.error(f"Payment received for unknown user email: {customer_email}")
        # Here we could trigger an alert to the support team
    except IntegrityError:
        # Stripe sent a duplicate webhook for an already processed payment. 
        # We safely ignore it, maintaining exact accounting consistency.
        logger.warning(f"Duplicate webhook detected for Payment Intent: {payment_intent_id}. Ignored.")
