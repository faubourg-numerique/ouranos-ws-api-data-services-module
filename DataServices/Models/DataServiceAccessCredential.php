<?php

namespace API\Modules\DataServices\Models;

use API\Models\Entity;
use API\Traits\Updatable;
use Core\Model;

class DataServiceAccessCredential extends Model
{
    use Updatable;

    const TYPE = "DataServiceAccessCredential";

    public string $id;
    public string $credentialType;
    public string $serviceType;
    public string|object $serializedCredential;
    public string $hasDataServiceAccess;

    public function toEntity(): Entity
    {
        $entity = new Entity();
        $entity->setId($this->id);
        $entity->setType(self::TYPE);
        $entity->setProperty("credentialType", $this->credentialType);
        $entity->setProperty("serviceType", $this->serviceType);
        // Store the credential as a JSON literal so the broker leaves its contents intact.
        $entity->setProperty("serializedCredential", json_encode($this->serializedCredential, JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION));
        $entity->setRelationship("hasDataServiceAccess", $this->hasDataServiceAccess);
        return $entity;
    }

    public function fromEntity(Entity $entity): void
    {
        $this->id = $entity->getId();
        $this->credentialType = $entity->getProperty("credentialType");
        $this->serviceType = $entity->getProperty("serviceType");
        $this->serializedCredential = json_decode($entity->getProperty("serializedCredential"), false, 512, JSON_THROW_ON_ERROR);
        $this->hasDataServiceAccess = $entity->getRelationship("hasDataServiceAccess");
    }
}
