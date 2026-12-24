"""Background a reader needs to understand a class of weakness, written once and checked by hand.

The model writes the explainers. This library is only the fallback: when an explainer still fails its checks after both
repairs, or the trims left the story too short, a paragraph from here takes its place. Every text is general knowledge
about the weakness class of the frozen CWE id. It names no product, no number and no attack that was seen, so it cannot
contradict the evidence. A sentence whose words this story's checks refuse is left out by the caller.
"""

FAMILIES = {
    'input': ((20, 1284, 1286, 1287, 754, 703, 228, 241, 444, 185, 436), (
        'Software spends most of its time reading things that somebody else has written. Before it acts on them, it is '
        'supposed to check that they have the expected shape and make sense together. A weakness of this class appears '
        'when such a check is missing or does not cover an unusual case. The software then keeps working with something '
        'its authors never planned for, and the result can differ from what the owner of the system expects.',
        'The difficult part of such checks is the rare case. A normal visitor never produces it, so the software behaves '
        'well in everyday use and the gap stays unnoticed. An attacker looks for exactly the unusual input that the '
        'authors did not think of, because that is where the software may make a wrong decision.')),
    'path': ((22, 23, 24, 25, 35, 36, 40, 73, 706), (
        'Many programs let a visitor ask for a file by its name. The program is supposed to stay inside the area that was '
        'set aside for this purpose and to refuse everything else. A path traversal weakness means that a specially '
        'written name can lead the program out of that area. The program then works with files that the visitor was never '
        'meant to reach.',
        'The name itself is the problem in such an attack. It looks like an ordinary request, but it contains parts that '
        'tell the program to step out of the allowed area. A careful program works out the real location before it does '
        'anything and refuses a location that lies elsewhere.')),
    'command': ((77, 78, 88), (
        'Server software often hands small jobs to the operating system it runs on. It builds a line of text that says '
        'what should be done and passes it on. If a part of that line comes from a visitor and is not cleaned properly, '
        'the visitor can slip in an extra instruction. The operating system cannot tell the difference and carries it '
        'out with the rights of the software.',
        'The danger lies in mixing instructions with data. A value that should only be data, such as a name in a form, '
        'is read as part of the instruction. Safe software keeps them apart, so a strange value stays a strange value '
        'and nothing more.')),
    'script': ((79, 80, 83, 87), (
        'A web page is built from content and from code that the browser runs. Cross-site scripting means that a website '
        'passes on text from a visitor without marking it as plain text. The browser of another person then treats that '
        'text as code belonging to the site. It runs with the rights that this person has on the site at that moment.',
        'The browser trusts what the website delivers and has no way to know who wrote it. That is why the website itself '
        'must make outside text harmless before it shows it. When this step is missing in a single place, that place is '
        'enough for an attack.')),
    'data_query': ((89, 90, 91, 564, 643, 943, 74, 75), (
        'Applications ask their data store for information by sending it a request written in a special language. Parts '
        'of that request often come from a visitor, for example a name to search for. An injection weakness means that '
        'such a part is not kept separate from the request itself. A specially written value can then change what the '
        'application asks for.',
        'The data store answers whatever it is asked, because it trusts the application. The application, in turn, does '
        'not notice that its request has a new meaning. Safe software sends the fixed part and the value of the visitor '
        'separately, so the value can never become part of the instruction.')),
    'code': ((94, 95, 96, 917, 1336), (
        'Some applications can build small pieces of program code while they run, for example to fill in a template. That '
        'is convenient, but it requires that nobody from outside can influence those pieces. A code injection weakness '
        'means that input from a visitor ends up inside them. The application then runs instructions that were written by '
        'someone else.',
        'Code that arrives this way runs with the same rights as the application itself. The application cannot tell it '
        'from its own instructions. The usual cure is to treat everything from outside strictly as data and never as '
        'something to run.')),
    'output': ((116, 117, 838), (
        'When software passes text on between its parts, some characters have a special meaning for the receiving '
        'part. They have to be marked, so that they are read as ordinary text. '
        'If this step is missing or done wrongly, the receiving part misunderstands the text and does something that the sender '
        'did not intend.',
        'Mistakes of this kind are easy to overlook, because ordinary text passes through unchanged. Only a value that contains '
        'the special characters reveals the gap. An attacker can choose such a value on purpose and in this way influence '
        'how the receiving part behaves.')),
    'memory': ((119, 120, 121, 122, 123, 124, 125, 126, 127, 129, 131, 190, 191, 680, 787, 788, 805, 823), (
        'A program keeps its data in areas of a fixed size. Before it writes or reads there, it is supposed to check that '
        'it stays inside the area. When that check is missing or wrong, the program works outside its own area. It can '
        'then damage neighbouring data or hand out information that belongs elsewhere.',
        'The effect of such an error depends on what lies next to the area. Sometimes the program simply stops. In worse '
        'cases an attacker who controls the input can influence what the program does next. That is why makers treat this '
        'class of error seriously even when only a crash has been seen.')),
    'lifetime': ((415, 416, 825, 672, 763, 911), (
        'A program borrows working space while it runs and gives it back when a job is finished. A use-after-free error '
        'means that the program returns the space but keeps using the old address. Meanwhile, the space may already hold '
        'something else. The program then works with the wrong contents without noticing it.',
        'An attacker tries to place their own contents in that space at the right moment. If this works, the program '
        'treats foreign contents as its own. The result ranges from a crash to a program that follows instructions from '
        'someone else.')),
    'race': ((362, 364, 366, 367, 667, 820), (
        'Modern systems do many things at the same time, and different parts often work on the same data. They have to '
        'agree on who may touch it and when. A race condition means that this agreement has a gap. The result then depends '
        'on which part happens to be faster.',
        'In everyday use the parts almost never collide, so the error stays hidden. An attacker can repeat the same steps '
        'again and again until the timing fits. In that short moment the system works with data that has just been changed '
        'or removed.')),
    'type_confusion': ((843, 704, 588, 681), (
        'Programs handle many kinds of objects, and each kind has its own layout. A type confusion error means that a '
        'program treats an object as a different kind than it really is. It then reads the wrong parts of it or uses them '
        'in the wrong way. Nothing in the object itself warns the program about the mistake.',
        'An attacker can prepare an object so that the mix-up works in their favour. What the program believes to be '
        'harmless data then decides what it does next. The cure is a strict check of the kind before the object is used.')),
    'uninitialised': ((457, 824, 908, 909, 665), (
        'Before a program uses a piece of working space, it should fill it with a known value. If this step is forgotten, '
        'the space still holds leftovers or nothing useful at all. The program continues as if the value were correct. '
        'What happens next depends on what was there before.',
        'An error of this kind may stay invisible for a long time, because the leftovers are often harmless. An attacker tries to '
        'influence them in advance. The program can then stop, reveal information or take a wrong turn.')),
    'access': ((284, 285, 862, 863, 425, 551, 639, 648, 269, 266, 250, 274, 280, 732, 276, 281, 693), (
        'Knowing who somebody is does not yet say what that person may do. Software therefore has to check for every '
        'single action whether it is allowed for this user. A weakness in this check means that an action is carried out '
        'although the user does not have the right to it. To the software, the request looks like any other.',
        'Gaps of this kind often appear where the check happens in the wrong place. A menu may hide a function, while the function '
        'itself still answers when somebody calls it directly. A reliable check stands right in front of the action and '
        'cannot be walked around.')),
    'login': ((287, 288, 289, 290, 291, 302, 303, 304, 305, 306, 307, 308, 592, 603, 836, 1390, 1391, 521, 640, 420), (
        'Before a system lets somebody in, it has to make sure that this person really is who they claim to be. Experts '
        'call this step authentication. A weakness here means that the step can be skipped, or that weak proof is accepted. '
        'The person behind the request is then treated like a user who has logged in properly.',
        'A system usually has more than a single way in: the normal page, a service for other programs, a function for '
        'support. All of them need the same strict check. If a single way in is weaker than the others, an attacker will '
        'choose exactly that way.')),
    'trust': ((345, 346, 347, 294, 295, 296, 297, 299, 354, 924, 565, 807), (
        'Systems often rely on statements made by another system, for example that a user has already logged in there. '
        'Such a statement carries a proof that it is genuine and unchanged. The receiving system has to check this proof '
        'every time. If the check is missing or incomplete, a forged statement is accepted as if it were real.',
        'A forged statement can claim almost anything, because the receiving system does not ask again. It simply believes '
        'what it reads. That makes this check more important than most others around it, although a user never sees it.')),
    'request_forgery': ((352, 1275), (
        'A browser remembers that its user is logged in and adds the proof of this to every request to that site. Another '
        'page can use this habit and send a request in the name of the user. The site sees a valid login and carries out '
        'the action. The user may not notice anything at all.',
        'The cure is a secret mark that only the real page knows and adds to its own forms. A request without this mark is '
        'then refused. Otherwise the site sees no difference between a real click and a forged request.')),
    'server_request': ((918, 441), (
        'Some server software fetches information from other addresses for its users. The address can come from the user, '
        'so the software has to check where it is about to connect. In a server-side request forgery this check is missing '
        'or too weak. The server then connects to places that the user could not reach directly.',
        'The internal network often trusts its own servers more than visitors from outside. That is why such a forged '
        'connection is useful to an attacker. The server becomes a messenger that can knock on doors inside the network.')),
    'deserialize': ((502,), (
        'Programs often pack an object into a stream of data, send it somewhere and unpack it again. Unpacking is '
        'more than reading, because the program builds a new object from what it receives. If the data comes from somebody '
        'it should not trust, that person can decide what is built. Building the wrong object can already set off '
        'unwanted actions.',
        'The safest approach is to unpack only a short list of expected kinds of objects and to refuse the rest. When the '
        'data itself may name the kind of object, this control is lost. The software then uses its own building blocks '
        'against itself.')),
    'reflection': ((470, 913), (
        'Some programs decide only while they run which of their building blocks they use, and they find the block by its '
        'name. That makes them flexible. If the name can come from outside, a visitor can point the program to a block that '
        'was never meant for this purpose. Experts call this unsafe reflection, because the program then starts something it '
        'was not supposed to start.',
        'The program itself does nothing unusual in such a case. It looks for the name, finds the block and uses it. A safe '
        'program compares the name with a short list of allowed blocks before it does so and refuses everything else.')),
    'attributes': ((915, 1321), (
        'Programs store the properties of an object under names, such as a title or an owner. Some of these properties are '
        'meant for users, others only for the program. A weakness of this class means that a visitor can also set the '
        'properties that are not meant for them. The program later relies on these values as if it had written them '
        'itself.',
        'The danger comes from accepting everything that arrives. A safe program takes only the properties it expects from a '
        'user and ignores the rest. Without this limit, a harmless form can change how the program behaves.')),
    'origin': ((98, 426, 427, 428, 494, 506, 829, 1357), (
        'Programs rarely come as a single piece. They load additional parts while they run or fetch updates from another '
        'place. Before they use such a part, they have to make sure that it comes from the right place and was not replaced. '
        'If this check is missing, a part prepared by somebody else is used as if it were genuine.',
        'A foreign part runs with the same rights as the program that loads it. The owner sees the familiar program and '
        'nothing that would raise doubts. That is why the check has to happen before the part is used and not later.')),
    'link': ((59, 61, 62, 64, 65, 1386), (
        'Operating systems know shortcuts that lead from a name to a file in another place. A program that works with a file '
        'may follow such a shortcut without noticing it. A link following weakness means that somebody can put a shortcut '
        'where the program expects an ordinary file. The program then works on a different file than intended.',
        'The weakness matters most when the program has more rights than the person who placed the shortcut. The program does the '
        'work that this person is not allowed to do. A careful program checks what the name really leads to before it '
        'touches the file.')),
    'references': ((610, 611, 776, 827), (
        'Some document formats allow a document to point to other files or addresses. The software that reads the document '
        'follows these pointers and adds what it finds there. A weakness of this class means that it also follows pointers '
        'that came from an untrusted sender. The document then makes the software open something that the sender could not '
        'open.',
        'The sender only has to deliver a document, and the software does the rest while reading it. Most software does not '
        'need such pointers at all. The usual cure is therefore to switch this feature off.')),
    'missing_object': ((476, 690), (
        'Programs work with references that tell them where an object can be found. Sometimes there is no object, and the '
        'program has to check this before it goes on. If the check is missing, the program reaches into nothing. The usual '
        'result is that it stops at once.',
        'A sudden stop is a problem of its own when other people depend on the service. An attacker who knows the right '
        'input can repeat it whenever the service has started again. The service then stays out of reach for its users.')),
    'upload': ((434, 351, 646), (
        'Many services accept files from their users, such as pictures or documents. The service must check what kind of '
        'file it really receives and where it is stored. A weakness here means that a file of a dangerous kind is accepted. '
        'If the server later runs it instead of only storing it, the sender of the file decides what the server does.',
        'The name of a file says little about its contents. A careful service looks at the contents, gives the file a new '
        'name and stores it in a place where nothing is ever run. Each of these steps closes a way that attackers like to '
        'use.')),
    'secrets': ((798, 259, 321, 1392, 1393, 522, 256, 257, 260, 312, 313, 319, 321, 549), (
        'Programs also need to prove who they are when they talk to each other. Sometimes the makers put this proof '
        'directly into the program. It is then the same in every installation and cannot be changed by the owner. Whoever '
        'finds it in a single copy can use it everywhere else.',
        'A built-in account does not look suspicious, because the system knows it and accepts it. A stronger choice '
        'of the owner does not help either, since the built-in proof stays valid beside it. Only a new version of the '
        'software can remove it.')),
    'disclosure': ((200, 201, 203, 209, 497, 532, 538, 548, 552, 359, 668), (
        'Software handles information that is meant only for certain people. It has to make sure that its answers contain '
        'no more than the asking person may see. An information disclosure weakness means that an answer reveals too much. '
        'The visitor does not have to change or break anything for this.',
        'The revealed information can look harmless on its own. Settings, names or internal addresses still help an '
        'attacker to prepare the next step. That is why such a gap deserves attention even when nothing was damaged.')),
    'redirect': ((601,), (
        'Many websites send their visitors on to another address, for example after they have logged in. The target is '
        'often written in the link itself. An open redirect means that the website does not check this target. A link that '
        'begins with the name of a trusted site can then lead to a completely different place.',
        'People look at the beginning of a link and trust the name they know. The attacker borrows exactly this trust. The '
        'website should only send visitors to targets on a short list of its own and refuse everything else.')),
    'resource': ((400, 401, 404, 407, 409, 674, 770, 771, 772, 834, 835, 1333), (
        'Every system can only handle a limited amount of work at the same time. Good software sets limits, so that a '
        'single visitor cannot use up everything. If such a limit is missing, a small request can cause a large amount of '
        'work. Other users then wait or get no answer at all.',
        'An attack of this kind does not have to steal or change anything. It is enough that the service is busy with useless work. '
        'The system often recovers when the requests stop, but until then its users stand in front of a closed door.')),
    'defaults': ((453, 1188, 16, 1394, 636, 455, 489, 912, 1295), (
        'Software arrives with settings that somebody chose in advance, and it has rules for the moment when something '
        'goes wrong. Both should lean to the safe side. A weakness of this class means that the software stays open where it '
        'should close. Nobody has to break a check, because the check does not stand in the way.',
        'Owners rarely notice this, since everything seems to work. The gap only shows when somebody tries a way that was '
        'never meant to be available. A safe design refuses in case of doubt and asks the owner to open a door on '
        'purpose.')),
    'warning': ((356, 357, 451, 1021, 449), (
        'Some actions are risky enough that software should ask the user before it carries them out. The warning gives the '
        'user a chance to stop. A weakness of this class means that the warning is missing or shows something misleading. '
        'The user then agrees to something without knowing it, or is never asked.',
        'People rely on what they see on the screen. If a message looks like it comes from a trusted sender, they treat it '
        'that way. The software therefore has to point out what does not fit, because the user has no other way to see '
        'it.')),
}

GENERAL = (
    'Software follows rules that decide who may do what and which input it accepts. A security weakness is a place where '
    'such a rule is missing or does not work as intended. In everyday use nobody notices it, because ordinary users never '
    'come near that place. An attacker looks for it on purpose and uses it to make the software do something that its owner '
    'did not want.',
    'A weakness alone does not cause damage. It matters because it gives an attacker a starting point, and because the '
    'same software runs in many places at once. That is why makers publish what they know about a weakness and tell their '
    'users what to do.')

MORE = (
    'Owners of a system rarely see a weakness themselves, because the system keeps working as usual. They depend on what makers, '
    'researchers and public authorities publish. Such notices say which software is concerned and what the owner should do. The '
    'earlier an owner reads them, the more time is left to plan the work.',
    'Maintenance is more than pressing a button. Other people rely on the system, so an owner picks a quiet moment, keeps a copy '
    'of the settings and checks afterwards that everything works. A list of all systems in use helps a lot, because nobody can '
    'maintain what nobody remembers.')


def texts(cwes):
    """[(general idea, why it works)] for the CWE ids in their order, each family once, the general pairs last."""
    out = []
    for c in cwes:
        n = int(str(c).upper().replace('CWE-', ''))
        for ids, pair in FAMILIES.values():
            if n in ids and pair not in out:
                out.append(pair)
    return out + [GENERAL, MORE]
