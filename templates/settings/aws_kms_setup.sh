# Gives Pemly limited access to AWS KMS. Paste all of this into AWS CloudShell, in the
# region that will hold the CA keys. It creates an IAM user and prints an access key for it.
(
set -euo pipefail
export AWS_PAGER=""

FOR="access-key"    # or "ec2-role" if Pemly runs on an EC2 instance, which needs no access key
NAME="pemly-kms"
REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-}}"

if [ -z "$REGION" ]; then echo "Set REGION to the region that will hold the CA keys."; exit 1; fi
identity="$(aws sts get-caller-identity --query '[Account,Arn]' --output text)"
account="$(echo "$identity" | cut -f1)"
partition="$(echo "$identity" | cut -f2 | cut -d: -f2)"

# Signing keys in this region only. Keys that encrypt your other data are out of reach.
# Deleting always takes the full 30 days, during which you can cancel it in the KMS console.
policy="$(cat <<JSON
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CheckConnection",
      "Effect": "Allow",
      "Action": "kms:ListKeys",
      "Resource": "*",
      "Condition": {"StringEquals": {"aws:RequestedRegion": "$REGION"}}
    },
    {
      "Sid": "CreateSigningKeys",
      "Effect": "Allow",
      "Action": "kms:CreateKey",
      "Resource": "*",
      "Condition": {"StringEquals": {"aws:RequestedRegion": "$REGION", "kms:KeyUsage": "SIGN_VERIFY"}}
    },
    {
      "Sid": "LabelThem",
      "Effect": "Allow",
      "Action": "kms:TagResource",
      "Resource": "arn:$partition:kms:$REGION:$account:key/*",
      "Condition": {"StringEquals": {"aws:RequestTag/CreatedBy": "pemly"}}
    },
    {
      "Sid": "SignWithThem",
      "Effect": "Allow",
      "Action": ["kms:GetPublicKey", "kms:Sign"],
      "Resource": "arn:$partition:kms:$REGION:$account:key/*",
      "Condition": {"StringEquals": {"kms:KeyUsage": "SIGN_VERIFY"}}
    },
    {
      "Sid": "DeleteThem",
      "Effect": "Allow",
      "Action": "kms:ScheduleKeyDeletion",
      "Resource": "arn:$partition:kms:$REGION:$account:key/*",
      "Condition": {
        "StringEquals": {"kms:KeyUsage": "SIGN_VERIFY"},
        "NumericGreaterThanEquals": {"kms:ScheduleKeyDeletionPendingWindowInDays": "30"}
      }
    }
  ]
}
JSON
)"

if [ "$FOR" = "ec2-role" ]; then
    trust='{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}'
    if aws iam get-role --role-name "$NAME" >/dev/null 2>&1; then
        echo "Updating the existing role $NAME."
    else
        aws iam create-role --role-name "$NAME" --assume-role-policy-document "$trust" >/dev/null
    fi
    aws iam put-role-policy --role-name "$NAME" --policy-name pemly-kms --policy-document "$policy"
    if aws iam get-instance-profile --instance-profile-name "$NAME" >/dev/null 2>&1; then :; else
        aws iam create-instance-profile --instance-profile-name "$NAME" >/dev/null
        aws iam add-role-to-instance-profile --instance-profile-name "$NAME" --role-name "$NAME"
    fi
    echo
    echo "Done. Attach the role to Pemly's instance:"
    echo "  EC2 console > the instance > Actions > Security > Modify IAM role > $NAME"
    echo "If Pemly runs in Docker there, also let containers reach the role:"
    echo "  aws ec2 modify-instance-metadata-options --region $REGION --http-put-response-hop-limit 2 --instance-id ..."
    echo
    echo "Then enter only this in Pemly, under Settings > CA Key Storage:"
    echo "  AWS region:         $REGION"
    exit 0
elif [ "$FOR" != "access-key" ]; then
    echo "FOR must be access-key or ec2-role."; exit 1
fi

old=""
if aws iam get-user --user-name "$NAME" >/dev/null 2>&1; then
    echo "Updating the existing user $NAME."
    old="$(aws iam list-access-keys --user-name "$NAME" --query 'AccessKeyMetadata[].AccessKeyId' --output text)"
    if [ "$(echo "$old" | wc -w)" -ge 2 ]; then
        echo "It already has two access keys, the most AWS allows: $old"
        echo "Delete the one Pemly does not use, then run this again:"
        echo "  aws iam delete-access-key --user-name $NAME --access-key-id ..."
        exit 1
    fi
else
    aws iam create-user --user-name "$NAME" >/dev/null
fi
aws iam put-user-policy --user-name "$NAME" --policy-name pemly-kms --policy-document "$policy"
key="$(aws iam create-access-key --user-name "$NAME" --query 'AccessKey.[AccessKeyId,SecretAccessKey]' --output text)"
id="$(echo "$key" | cut -f1)"
secret="$(echo "$key" | cut -f2)"

echo "Waiting for AWS to activate the key..."
status="It is not active yet. If Pemly cannot connect, wait a minute and try again."
for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
    sleep 5
    if env -u AWS_SESSION_TOKEN AWS_ACCESS_KEY_ID="$id" AWS_SECRET_ACCESS_KEY="$secret" \
        aws kms list-keys --region "$REGION" --max-items 1 >/dev/null 2>&1; then
        status="It works."
        break
    fi
done

echo
echo "Done. $status Enter these in Pemly, under Settings > CA Key Storage:"
echo
echo "  AWS region:         $REGION"
echo "  Access key ID:      $id"
echo "  Secret access key:  $secret"
echo
echo "The secret is not shown again. Treat it like a password, and run 'clear' when you are done."
if [ -n "$old" ]; then
    echo "The older key still works. Once Pemly uses the new one, delete it:"
    echo "  aws iam delete-access-key --user-name $NAME --access-key-id $old"
fi
)
