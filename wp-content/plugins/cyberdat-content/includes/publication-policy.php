<?php
/** Publication calendar, deliberately independent of the WordPress/site/server timezone. */
defined('ABSPATH') || exit;
final class CDCA_Publication_Policy {
    public const ZONE = 'Europe/Berlin';
    public const DEFAULT_SLOTS = ['08:00','11:00','14:00','17:00','20:00'];

    public static function slots($slots): array {
        cdca_need(is_array($slots) && count($slots) >= 1 && count($slots) <= 24, 'publication_slots');
        foreach ($slots as $slot) {
            cdca_need(is_string($slot) && preg_match('/^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/D', $slot), 'publication_slots');
        }
        cdca_need(count(array_unique($slots)) === count($slots), 'publication_slots');
        sort($slots, SORT_STRING);
        return array_values($slots);
    }

    /** A nonexistent DST wall time is skipped; an ambiguous wall time gets one reservation. */
    public static function calendar(int $now, array $slots, int $days = 90): array {
        $zone = new DateTimeZone(self::ZONE);
        $day = (new DateTimeImmutable('@'.$now))->setTimezone($zone)->setTime(12, 0);
        $out = [];
        for ($i = 0; $i < $days; ++$i) {
            $date = $day->modify('+'.$i.' days')->format('Y-m-d');
            foreach (self::slots($slots) as $slot) {
                $local = $date.' '.$slot;
                $time = DateTimeImmutable::createFromFormat('!Y-m-d H:i', $local, $zone);
                if ($time && $time->format('Y-m-d H:i') === $local && $time->getTimestamp() > $now) {
                    $out[] = $time->getTimestamp();
                }
            }
        }
        sort($out, SORT_NUMERIC);
        return $out;
    }

    public static function next(int $now, array $slots, array $occupied): int {
        $taken = array_fill_keys($occupied, true);
        foreach (self::calendar($now, $slots) as $stamp) {
            if (!isset($taken[$stamp])) { return $stamp; }
        }
        throw new CDCA_Error('publication_calendar_full');
    }

    public static function label(int $stamp): string {
        return (new DateTimeImmutable('@'.$stamp))->setTimezone(new DateTimeZone(self::ZONE))->format('Y-m-d H:i T');
    }

    public static function urgent(array $document, array $snapshot): bool {
        $facts = CDCA_Cover_Policy::facts($document, $snapshot);
        foreach ($facts['chips'] as $chip) {
            if (in_array($chip['kind'], ['kev','zero_day'], true)) { return true; }
        }
        return false;
    }
}
